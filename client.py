# Terminal client for the CSC154 secure chat project.

import argparse
import getpass
import json
from pathlib import Path
from queue import Empty, Queue
import socket
import threading
import time
import uuid

from crypto_utils import (
    MAX_COUNTER,
    SecurityError,
    decrypt_and_verify,
    encrypt_and_sign,
    key_fingerprint,
    load_or_create_keypair,
    load_public_key,
    public_key_pem,
    validate_header,
)
from protocol import ProtocolError, receive_message, send_message, validate_username


# Replace the state file only after the new version has been written.
def save_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    temporary.replace(path)


class ChatClient:
    def __init__(self, username, private_key, directory):
        self.username = username
        self.private_key = private_key
        self.connection = None
        self.receiver = None
        self.stopped = threading.Event()

        self.pending = {}
        self.pending_lock = threading.Lock()
        self.state_lock = threading.Lock()

        self.counter_path = directory / "message_state.json"
        self.peers_path = directory / "trusted_peers.json"

        self.counters = {"sent": 0, "received": {}}
        if self.counter_path.exists():
            self.counters = json.loads(self.counter_path.read_text(encoding="utf-8"))

        self.peers = {}
        if self.peers_path.exists():
            saved_peers = json.loads(self.peers_path.read_text(encoding="utf-8"))
            self.peers = {
                name: load_public_key(pem) for name, pem in saved_peers.items()
            }

    def connect(self, host, port):
        self.connection = socket.create_connection((host, port), timeout=10)
        send_message(self.connection, {
            "type": "REGISTER",
            "username": self.username,
            "public_key": public_key_pem(self.private_key.public_key()),
        })

        # Wait for registration before giving the receive thread the socket.
        reply = receive_message(self.connection)
        if reply["type"] == "ERROR":
            raise ProtocolError(f"Registration refused: {reply.get('message')!r}")
        if reply["type"] != "REGISTERED" or reply.get("username") != self.username:
            raise ProtocolError("Expected a registration confirmation.")

        self.connection.settimeout(None)
        self.receiver = threading.Thread(target=self.receive_loop, daemon=True)
        self.receiver.start()

    def receive_loop(self):
        try:
            while not self.stopped.is_set():
                packet = receive_message(self.connection)
                try:
                    self.handle_packet(packet)
                except (ValueError, OSError) as error:
                    print(f"\n[Rejected] {error}", flush=True)
        except (EOFError, OSError, ProtocolError) as error:
            if not self.stopped.is_set():
                print(f"\n[Disconnected] {error}", flush=True)
        finally:
            self.stopped.set()

    def handle_packet(self, packet):
        kind = packet["type"]

        if kind in ("KEY_RESPONSE", "ERROR"):
            request_id = packet.get("request_id")
            if isinstance(request_id, str):
                with self.pending_lock:
                    reply_queue = self.pending.get(request_id)
                    if reply_queue is not None:
                        reply_queue.put(packet)
                        return

            if kind == "ERROR":
                print(f"\n[Server error] {packet.get('message')!r}", flush=True)
            return

        if kind == "USER_LIST":
            users = packet.get("users")
            if not isinstance(users, list):
                raise ProtocolError("Invalid online user list.")
            names = [validate_username(name) for name in users]
            print("\nOnline: " + ", ".join(names), flush=True)
            return

        if kind == "CHAT":
            self.receive_chat(packet)
            return

        raise ProtocolError("Unexpected packet type.")

    def request_public_key(self, username):
        # Match the reply to this lookup even if other packets arrive first.
        request_id = uuid.uuid4().hex
        reply_queue = Queue()
        with self.pending_lock:
            self.pending[request_id] = reply_queue

        try:
            send_message(self.connection, {
                "type": "KEY_REQUEST",
                "username": username,
                "request_id": request_id,
            })
            try:
                reply = reply_queue.get(timeout=10)
            except Empty as error:
                raise ProtocolError("Public key lookup timed out.") from error

            if reply["type"] == "ERROR":
                raise ProtocolError(f"Public key lookup failed: {reply.get('message')!r}")
            if reply.get("username") != username:
                raise SecurityError("The key reply names the wrong user.")
            return load_public_key(reply.get("public_key"))
        finally:
            with self.pending_lock:
                self.pending.pop(request_id, None)

    def trust_peer(self, username):
        validate_username(username)
        key = self.request_public_key(username)
        fingerprint = key_fingerprint(key)
        existing = self.peers.get(username)

        if existing is not None:
            if key_fingerprint(existing) != fingerprint:
                raise SecurityError("Peer key changed. Verify it with the user directly.")
            print(f"Saved fingerprint matches for {username}.")
            return existing

        print(f"{username}'s fingerprint: {fingerprint}")
        print("Compare it with the /fingerprint output on their own client.")
        if input("Do they match? Type yes to trust: ").strip().lower() != "yes":
            raise SecurityError("Peer key was not trusted.")

        updated = {**self.peers, username: key}
        save_json(self.peers_path, {
            name: public_key_pem(peer_key) for name, peer_key in updated.items()
        })
        self.peers = updated
        return key

    def send_chat(self, recipient, text):
        validate_username(recipient)
        key = self.peers.get(recipient)
        if key is None:
            key = self.trust_peer(recipient)

        # Save the number before sending so a restart cannot reuse it.
        with self.state_lock:
            number = self.counters["sent"] + 1
            if number > MAX_COUNTER:
                raise SecurityError("Message counter exhausted.")
            updated = {**self.counters, "sent": number}
            save_json(self.counter_path, updated)
            self.counters = updated

        header = {
            "from": self.username,
            "to": recipient,
            "message_number": number,
            "timestamp": int(time.time()),
        }
        packet = encrypt_and_sign(text, self.private_key, key, header)
        send_message(self.connection, packet)
        print(f"Encrypted message sent to the relay for {recipient}.")

    def receive_chat(self, packet):
        validate_header(packet)
        if packet["to"] != self.username:
            raise SecurityError("Message was addressed to a different recipient.")

        sender = packet["from"]
        number = packet["message_number"]
        key = self.peers.get(sender)
        if key is None:
            raise SecurityError(f"Run /key {sender} to verify the sender, then ask them to resend.")

        with self.state_lock:
            last_number = self.counters["received"].get(sender, 0)
            if number <= last_number:
                raise SecurityError("Replay rejected: message number was already reached.")

            # An invalid message must never advance the stored receive counter.
            text = decrypt_and_verify(packet, self.private_key, key)
            received = {**self.counters["received"], sender: number}
            updated = {**self.counters, "received": received}
            save_json(self.counter_path, updated)
            self.counters = updated

        print(f"\n{sender} [signature verified]: {text!r}", flush=True)

    def close(self):
        self.stopped.set()
        if self.connection is not None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
        if self.receiver is not None:
            self.receiver.join(timeout=2)


def main():
    parser = argparse.ArgumentParser(description="CSC154 secure chat client")
    parser.add_argument("username")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()

    client = None
    commands = "Commands: /key USER, /msg USER MESSAGE, /fingerprint, /help, /quit"

    try:
        username = validate_username(args.username)
        directory = Path("keys") / username
        creating = not (directory / "identity_private.pem").exists()

        if creating:
            password = getpass.getpass("Create key password: ")
            if password != getpass.getpass("Confirm key password: "):
                raise SecurityError("Passwords do not match.")
        else:
            password = getpass.getpass("Unlock key password: ")

        private_key, _ = load_or_create_keypair(directory, password.encode("utf-8"))
        del password
        fingerprint = key_fingerprint(private_key.public_key())
        print(f"Your public key fingerprint: {fingerprint}")

        client = ChatClient(username, private_key, directory)
        client.connect(args.host, args.port)
        print(commands)

        while not client.stopped.is_set():
            # Keep everything after the recipient together as message text.
            parts = input("> ").split(maxsplit=2)
            if client.stopped.is_set():
                break
            if not parts:
                continue

            try:
                if parts == ["/quit"]:
                    break
                if parts == ["/fingerprint"]:
                    print(fingerprint)
                elif parts[0] == "/key" and len(parts) == 2:
                    client.trust_peer(parts[1])
                elif parts[0] == "/msg" and len(parts) == 3:
                    client.send_chat(parts[1], parts[2])
                else:
                    print(commands)
            except (ValueError, OSError) as error:
                print(f"[Error] {error}")

    except (EOFError, KeyboardInterrupt):
        print("\nLeaving chat.")
    except (ValueError, OSError) as error:
        print(f"[Error] {error}")
        return 1
    finally:
        if client is not None:
            client.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())