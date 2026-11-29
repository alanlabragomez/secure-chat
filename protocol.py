# Shared functions for sending and receiving JSON messages over TCP.

import json
import re
import struct


MAX_PACKET_BYTES = 1024 * 1024
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")


# Raised when a message does not follow our protocol.
class ProtocolError(ValueError):
    pass


def validate_username(username):
    # Restrict usernames so they cannot contain separators used in signed messages.
    if not isinstance(username, str):
        raise ProtocolError("Username must be a string.")

    if not USERNAME_PATTERN.fullmatch(username):
        raise ProtocolError(
            "Username must contain 1-32 letters, numbers, underscores, or hyphens."
        )

    return username


def send_message(connection, message):
    if not isinstance(message, dict):
        raise ProtocolError("Message must be a dictionary.")

    if not isinstance(message.get("type"), str):
        raise ProtocolError("Message must include a string type field.")

    # Encode first so the length measures bytes, which is what TCP sends.
    payload = json.dumps(
        message,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    if not 0 < len(payload) <= MAX_PACKET_BYTES:
        raise ProtocolError("Message exceeds the 1 MiB limit.")

    # Pack the payload length into a four-byte header in network byte order.
    header = struct.pack("!I", len(payload))
    connection.sendall(header + payload)


def _receive_exactly(connection, byte_count):
    received = bytearray()

    # TCP may return only part of the requested data in one recv() call.
    while len(received) < byte_count:
        remaining = byte_count - len(received)
        chunk = connection.recv(remaining)

        if not chunk:
            raise EOFError("Connection closed before a complete message arrived.")

        received.extend(chunk)

    return bytes(received)


def receive_message(connection):
    # Read the length first so we know where this message ends.
    header = _receive_exactly(connection, 4)
    payload_length = struct.unpack("!I", header)[0]

    if not 0 < payload_length <= MAX_PACKET_BYTES:
        raise ProtocolError("Invalid message length.")

    payload = _receive_exactly(connection, payload_length)

    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProtocolError("Message is not valid UTF-8 JSON.") from error

    if not isinstance(message, dict):
        raise ProtocolError("Message must be a JSON object.")

    if not isinstance(message.get("type"), str):
        raise ProtocolError("Message must include a string type field.")

    return message