# Local tests for encryption, identity keys, replay checks, and TCP framing.

from contextlib import redirect_stdout
import io
from pathlib import Path
import secrets
import socket
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa

from client import ChatClient
from crypto_utils import (
    SecurityError, decode_bytes, decrypt_and_verify, encode_bytes,
    encrypt_and_sign, key_fingerprint, load_or_create_keypair,
)
from protocol import receive_message, send_message


class SecureChatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.bob = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.carol = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.header = {
            "from": "Alice", "to": "Bob",
            "message_number": 1, "timestamp": 1800000000,
        }
        self.packet = encrypt_and_sign(
            "Hello Bob", self.alice, self.bob.public_key(), self.header
        )

    def test_valid_message_round_trip(self):
        text = decrypt_and_verify(self.packet, self.bob, self.alice.public_key())
        self.assertEqual(text, "Hello Bob")

    def test_changed_headers_and_binary_fields_are_rejected(self):
        changes = {"from": "Carol", "to": "Carol", "message_number": 2,
                   "timestamp": 1800000001}
        for field in ("encrypted_aes_key", "nonce", "ciphertext", "signature"):
            data = bytearray(decode_bytes(self.packet[field]))
            data[0] ^= 1
            changes[field] = encode_bytes(data)

        for field, replacement in changes.items():
            with self.subTest(field=field):
                modified = {**self.packet, field: replacement}
                with self.assertRaisesRegex(SecurityError, "Signature verification"):
                    decrypt_and_verify(modified, self.bob, self.alice.public_key())

    def test_wrong_sender_key_is_rejected(self):
        with self.assertRaisesRegex(SecurityError, "Signature verification"):
            decrypt_and_verify(self.packet, self.bob, self.carol.public_key())

    def test_wrong_recipient_key_is_rejected(self):
        with self.assertRaisesRegex(SecurityError, "decrypt the AES key"):
            decrypt_and_verify(self.packet, self.carol, self.alice.public_key())

    def test_private_key_is_encrypted_and_reused(self):
        with TemporaryDirectory() as directory:
            password = secrets.token_bytes(32)
            original, created = load_or_create_keypair(directory, password)
            self.assertTrue(created)
            pem = (Path(directory) / "identity_private.pem").read_bytes()
            self.assertTrue(pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))

            with self.assertRaisesRegex(SecurityError, "could not be unlocked"):
                load_or_create_keypair(directory, secrets.token_bytes(32))

            loaded, created = load_or_create_keypair(directory, password)
            self.assertFalse(created)
            self.assertEqual(
                key_fingerprint(original.public_key()),
                key_fingerprint(loaded.public_key()),
            )

    def test_only_valid_messages_advance_replay_counter(self):
        with TemporaryDirectory() as directory:
            directory = Path(directory)
            bob = ChatClient("Bob", self.bob, directory)
            bob.peers["Alice"] = self.alice.public_key()
            modified = {**self.packet, "message_number": 99}

            with redirect_stdout(io.StringIO()) as output:
                with self.assertRaisesRegex(SecurityError, "Signature verification"):
                    bob.receive_chat(modified)
                self.assertEqual(output.getvalue(), "")
                bob.receive_chat(self.packet)
            self.assertIn("[signature verified]", output.getvalue())

            # A new client instance must still reject the accepted packet.
            restarted = ChatClient("Bob", self.bob, directory)
            restarted.peers["Alice"] = self.alice.public_key()
            with self.assertRaisesRegex(SecurityError, "Replay rejected"):
                restarted.receive_chat(self.packet)

    def test_two_framed_packets_stay_separate(self):
        sender, receiver = socket.socketpair()
        with sender, receiver:
            sender.settimeout(2)
            receiver.settimeout(2)
            first = {"type": "TEST", "data": "x" * 4096}
            second = {"type": "TEST", "data": "next packet"}
            send_message(sender, first)
            send_message(sender, second)
            self.assertEqual(receive_message(receiver), first)
            self.assertEqual(receive_message(receiver), second)


if __name__ == "__main__":
    unittest.main()