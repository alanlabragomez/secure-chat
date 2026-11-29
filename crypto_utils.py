# Key management and message encryption for the chat client.

import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from protocol import ProtocolError, validate_username


SIGNED_FIELDS = (
    "from", "to", "message_number", "timestamp",
    "encrypted_aes_key", "nonce", "ciphertext",
)
MAX_COUNTER = 2**63 - 1
MAX_MESSAGE_BYTES = 64 * 1024

OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


class SecurityError(ValueError):
    pass


def public_key_pem(key):
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def load_public_key(pem):
    if not isinstance(pem, str):
        raise SecurityError("Public key must be a PEM string.")

    try:
        key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError) as error:
        raise SecurityError("Invalid public key.") from error

    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise SecurityError("Public key must be RSA with at least 2048 bits.")

    return key


def key_fingerprint(key):
    # Hash the key bytes so the fingerprint does not depend on PEM formatting.
    der = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def load_or_create_keypair(directory, password):
    if not password:
        raise SecurityError("Enter a nonempty password for your private key.")

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_path = directory / "identity_private.pem"

    try:
        pem = private_path.read_bytes()
    except FileNotFoundError:
        created = True
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        )

        # Create the file with owner-only permissions and refuse to overwrite it.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(private_path, flags, 0o600), "wb") as file:
            file.write(pem)
    else:
        created = False
        try:
            private_key = serialization.load_pem_private_key(pem, password)
        except (ValueError, TypeError) as error:
            raise SecurityError("Private key could not be unlocked.") from error

    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 2048:
        raise SecurityError("Private key must be RSA with at least 2048 bits.")

    (directory / "identity_public.pem").write_text(
        public_key_pem(private_key.public_key()),
        encoding="ascii",
    )
    return private_key, created


def encode_bytes(data):
    return base64.b64encode(data).decode("ascii")


def decode_bytes(value):
    if not isinstance(value, str):
        raise SecurityError("Expected a base64 string.")

    try:
        data = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise SecurityError("Invalid base64 data.") from error

    if encode_bytes(data) != value:
        raise SecurityError("Base64 data is not in its standard form.")

    return data


def validate_header(packet):
    try:
        validate_username(packet.get("from"))
        validate_username(packet.get("to"))
    except ProtocolError as error:
        raise SecurityError("Invalid sender or recipient.") from error

    for field in ("message_number", "timestamp"):
        value = packet.get(field)
        if type(value) is not int or not 1 <= value <= MAX_COUNTER:
            raise SecurityError(f"{field} must be a positive 63-bit integer.")


def canonical_message(packet):
    # Both clients must hash the same fields in exactly this order.
    validate_header(packet)
    for field in ("encrypted_aes_key", "nonce", "ciphertext"):
        decode_bytes(packet.get(field))

    return "|".join(str(packet[field]) for field in SIGNED_FIELDS).encode("utf-8")


def encrypt_and_sign(plaintext, sender_private_key, recipient_public_key, header):
    validate_header(header)
    data = plaintext.encode("utf-8")
    if not 0 < len(data) <= MAX_MESSAGE_BYTES:
        raise SecurityError("Message must contain 1 to 65536 UTF-8 bytes.")

    # Give every message its own AES key and 12-byte nonce.
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, None)

    # Only the recipient's private key can unwrap this AES key.
    encrypted_key = recipient_public_key.encrypt(aes_key, OAEP)
    packet = {
        "type": "CHAT",
        "from": header["from"],
        "to": header["to"],
        "message_number": header["message_number"],
        "timestamp": header["timestamp"],
        "encrypted_aes_key": encode_bytes(encrypted_key),
        "nonce": encode_bytes(nonce),
        "ciphertext": encode_bytes(ciphertext),
    }

    # Prehashed tells RSA-PSS that SHA-256 has already been applied.
    digest = hashlib.sha256(canonical_message(packet)).digest()
    signature = sender_private_key.sign(
        digest, PSS, utils.Prehashed(hashes.SHA256())
    )
    packet["signature"] = encode_bytes(signature)
    return packet


def decrypt_and_verify(packet, recipient_private_key, sender_public_key):
    if not isinstance(packet, dict) or packet.get("type") != "CHAT":
        raise SecurityError("Expected a CHAT packet.")

    if set(packet) != {"type", "signature", *SIGNED_FIELDS}:
        raise SecurityError("Missing or unexpected CHAT fields.")

    # Reject an invalid signature before attempting either decryption step.
    digest = hashlib.sha256(canonical_message(packet)).digest()
    signature = decode_bytes(packet["signature"])
    try:
        sender_public_key.verify(
            signature, digest, PSS, utils.Prehashed(hashes.SHA256())
        )
    except InvalidSignature as error:
        raise SecurityError("Signature verification failed.") from error

    nonce = decode_bytes(packet["nonce"])
    ciphertext = decode_bytes(packet["ciphertext"])
    if len(nonce) != 12 or not 16 <= len(ciphertext) <= MAX_MESSAGE_BYTES + 16:
        raise SecurityError("Invalid nonce or ciphertext length.")

    try:
        aes_key = recipient_private_key.decrypt(
            decode_bytes(packet["encrypted_aes_key"]), OAEP
        )
    except ValueError as error:
        raise SecurityError("Could not decrypt the AES key.") from error

    if len(aes_key) != 32:
        raise SecurityError("Expected a 256-bit AES key.")

    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError) as error:
        raise SecurityError("Could not authenticate or decode the message.") from error