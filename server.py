# Secure chat relay server.
#
# The relay keeps a directory of online usernames and their RSA public keys,
# answers public-key lookups, and forwards CHAT packets by their "to" field.
# It reads only the routing fields of a CHAT packet and logs the base64 data it
# relays. It never receives a private key or an AES key in usable form.
#
# Start it with --malicious to tamper with messages on request from the server
# console, so the demo can show that clients detect and reject each change.
# See README.md for the shared packet formats and demo steps.

import argparse
import base64
import binascii
import json
import logging
import socket
import threading

from crypto_utils import load_public_key
from protocol import ProtocolError, receive_message, send_message, validate_username


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8001
REGISTER_TIMEOUT = 30
MAX_REQUEST_ID_LENGTH = 64

log = logging.getLogger("relay")
# Full JSON copies of relayed packets go here when --log-file is given.
packet_log = logging.getLogger("relay.packets")
packet_log.propagate = False

# Map usernames to their client record (connection, public key, send lock).
clients = {}
clients_lock = threading.Lock()
# Serialize user list broadcasts so clients never receive them out of order.
broadcast_lock = threading.Lock()

# Malicious demo state. The armed attack applies to the next CHAT packet only.
malicious_mode = False
attack_lock = threading.Lock()
pending_attack = None
last_delivered = None


class Client:
    def __init__(self, connection, address):
        self.connection = connection
        self.address = address
        self.username = None
        self.public_key = None
        self.send_lock = threading.Lock()


def send_to_client(client, packet):
    # One lock per socket keeps frames from different threads from mixing.
    try:
        with client.send_lock:
            send_message(client.connection, packet)
        return True
    except OSError as error:
        # The client's own thread notices the broken socket and removes it.
        log.warning("Could not send to %s: %s", client.username or client.address, error)
        return False


def send_error(client, message, request_id=None):
    packet = {"type": "ERROR", "message": message}
    if request_id is not None:
        packet["request_id"] = request_id
    send_to_client(client, packet)


def register_client(client, packet):
    if packet["type"] != "REGISTER":
        raise ProtocolError("The first packet must be REGISTER.")

    username = validate_username(packet.get("username"))
    public_key = packet.get("public_key")
    # Raises SecurityError unless this is an RSA public key of at least 2048 bits.
    load_public_key(public_key)

    # Hold the send lock until REGISTERED is on the wire. Another thread that
    # finds this client in the directory waits here before sending anything.
    with client.send_lock:
        with clients_lock:
            if username in clients:
                raise ProtocolError(f"Username {username} is already online.")
            client.username = username
            client.public_key = public_key
            clients[username] = client
        send_message(client.connection, {"type": "REGISTERED", "username": username})

    log.info("REGISTER %s from %s:%s", username, *client.address[:2])
    return username


def broadcast_user_list():
    with broadcast_lock:
        with clients_lock:
            users = sorted(clients)
            targets = list(clients.values())

        packet = {"type": "USER_LIST", "users": users}
        for target in targets:
            send_to_client(target, packet)

    log.info("ONLINE %s", ", ".join(users) or "(nobody)")


def handle_key_request(client, packet):
    request_id = packet.get("request_id")
    if not isinstance(request_id, str) or not 0 < len(request_id) <= MAX_REQUEST_ID_LENGTH:
        raise ProtocolError("KEY_REQUEST needs a request_id string of 1-64 characters.")

    username = packet.get("username")
    try:
        validate_username(username)
    except ProtocolError as error:
        send_error(client, str(error), request_id)
        return

    with clients_lock:
        target = clients.get(username)
        public_key = target.public_key if target is not None else None

    if public_key is None:
        log.info("KEY %s asked for %s, who is not online", client.username, username)
        send_error(client, f"User {username} is not online.", request_id)
        return

    log.info("KEY %s asked for %s's public key", client.username, username)
    send_to_client(client, {
        "type": "KEY_RESPONSE",
        "username": username,
        "request_id": request_id,
        "public_key": public_key,
    })


def shorten(value, limit):
    if not isinstance(value, str):
        return repr(value)
    if len(value) <= limit:
        return value
    return f"{value[:limit]}... ({len(value)} chars)"


def log_chat(packet, delivered_to, note=None):
    # Everything printed below is either routing data or base64 that only the
    # recipient's private key can open. The relay has nothing more to show.
    tag = f"  [MALICIOUS: {note}]" if note else ""
    log.info(
        "RELAY from=%s to=%s delivered_to=%s message_number=%s timestamp=%s%s\n"
        "    ciphertext:        %s\n"
        "    nonce:             %s\n"
        "    encrypted_aes_key: %s\n"
        "    signature:         %s",
        packet.get("from"), packet.get("to"), delivered_to,
        packet.get("message_number"), packet.get("timestamp"), tag,
        shorten(packet.get("ciphertext"), 200),
        shorten(packet.get("nonce"), 200),
        shorten(packet.get("encrypted_aes_key"), 48),
        shorten(packet.get("signature"), 48),
    )
    packet_log.info(json.dumps({"delivered_to": delivered_to, "note": note, "packet": packet}))


def apply_attack(packet, recipient):
    # Return the packet to forward, who receives it, and a note for the log.
    global pending_attack
    with attack_lock:
        attack, pending_attack = pending_attack, None

    if attack is None:
        return packet, recipient, None

    kind, argument = attack
    changed = dict(packet)

    if kind == "flip":
        try:
            data = bytearray(base64.b64decode(changed["ciphertext"], validate=True))
        except (KeyError, TypeError, binascii.Error):
            log.warning("Could not flip a byte: the ciphertext is not base64.")
            return packet, recipient, None
        if not data:
            return packet, recipient, None
        data[0] ^= 0xFF
        changed["ciphertext"] = base64.b64encode(bytes(data)).decode("ascii")
        return changed, recipient, "flipped ciphertext byte 0"

    if kind == "recipient":
        changed["to"] = argument
        return changed, argument, f"changed 'to' from {recipient} to {argument}"

    if kind == "number":
        old = changed.get("message_number")
        new = argument if argument is not None else (old + 1000 if type(old) is int else 1000)
        changed["message_number"] = new
        return changed, recipient, f"changed message_number from {old} to {new}"

    if kind == "misroute":
        return packet, argument, f"sent a message for {recipient} to {argument}"

    return packet, recipient, None


def relay_chat(client, packet):
    # Read only the routing fields. Everything else is opaque to the relay.
    if packet.get("from") != client.username:
        raise ProtocolError("CHAT 'from' must match your registered username.")
    recipient = validate_username(packet.get("to"))

    forward, deliver_to, note = packet, recipient, None
    if malicious_mode:
        forward, deliver_to, note = apply_attack(packet, recipient)

    with clients_lock:
        target = clients.get(deliver_to)

    if target is None:
        log.info("DROP from=%s to=%s: %s is not online", client.username, recipient, deliver_to)
        send_error(client, f"User {deliver_to} is not online.")
        return

    log_chat(forward, deliver_to, note)
    delivered = send_to_client(target, forward)

    # Keep the last untouched delivery so the console can replay it later.
    if delivered and note is None:
        global last_delivered
        with attack_lock:
            last_delivered = (packet, deliver_to)


def replay_last():
    with attack_lock:
        saved = last_delivered
    if saved is None:
        print("Nothing to replay yet. Relay one normal message first.")
        return

    packet, recipient = saved
    with clients_lock:
        target = clients.get(recipient)
    if target is None:
        print(f"{recipient} is not online.")
        return

    log_chat(packet, recipient, "resent an earlier valid message")
    send_to_client(target, packet)


CONSOLE_HELP = """\
Malicious relay commands (each one changes the NEXT chat message only):
  flip             flip one byte of the ciphertext
  recipient USER   rewrite the signed 'to' field to USER and deliver it to USER
  number [N]       rewrite the signed message_number (default: add 1000)
  misroute USER    deliver the message unchanged to USER instead
  replay           resend the last normal message to its recipient right now
  status           show the armed attack
  clear            disarm the armed attack
  help             show this list"""


def arm(attack, description):
    global pending_attack
    with attack_lock:
        pending_attack = attack
    print(f"Armed: {description}")


def run_console():
    global pending_attack
    print(CONSOLE_HELP)
    while True:
        try:
            line = input()
        except (EOFError, OSError):
            return

        parts = line.split()
        if not parts:
            continue
        command, arguments = parts[0].lower(), parts[1:]

        try:
            if command == "flip" and not arguments:
                arm(("flip", None), "flip one ciphertext byte of the next message")
            elif command in ("recipient", "misroute") and len(arguments) == 1:
                user = validate_username(arguments[0])
                if command == "recipient":
                    arm(("recipient", user), f"rewrite the next message's 'to' to {user}")
                else:
                    arm(("misroute", user), f"deliver the next message to {user}")
            elif command == "number" and len(arguments) <= 1:
                number = int(arguments[0]) if arguments else None
                if number is not None and number < 1:
                    raise ValueError("The message number must be positive.")
                arm(("number", number), "rewrite the next message's message_number")
            elif command == "replay" and not arguments:
                replay_last()
            elif command == "status" and not arguments:
                with attack_lock:
                    print(f"Armed attack: {pending_attack or 'none'}")
            elif command == "clear" and not arguments:
                with attack_lock:
                    pending_attack = None
                print("Disarmed.")
            else:
                print(CONSOLE_HELP)
        except ValueError as error:
            print(f"[Error] {error}")


def remove_client(client):
    removed = False
    with clients_lock:
        if client.username is not None and clients.get(client.username) is client:
            del clients[client.username]
            removed = True

    try:
        client.connection.close()
    except OSError:
        pass

    if removed:
        log.info("LEAVE %s", client.username)
        broadcast_user_list()


def handle_client(connection, address):
    client = Client(connection, address)
    log.info("CONNECT %s:%s", *address[:2])

    try:
        # Drop connections that never register instead of holding a thread.
        connection.settimeout(REGISTER_TIMEOUT)
        try:
            register_client(client, receive_message(connection))
        except ValueError as error:
            # ProtocolError and SecurityError are both ValueErrors.
            log.info("REFUSED %s:%s: %s", *address[:2], error)
            send_error(client, str(error))
            return
        connection.settimeout(None)
        broadcast_user_list()

        while True:
            packet = receive_message(connection)
            kind = packet["type"]
            try:
                if kind == "KEY_REQUEST":
                    handle_key_request(client, packet)
                elif kind == "CHAT":
                    relay_chat(client, packet)
                else:
                    send_error(client, f"Unknown packet type {kind[:32]!r}.")
            except ProtocolError as error:
                send_error(client, str(error))

    except (EOFError, OSError, ProtocolError) as error:
        log.info("DISCONNECT %s: %s", client.username or f"{address[0]}:{address[1]}", error)
    finally:
        remove_client(client)


def main():
    global malicious_mode

    parser = argparse.ArgumentParser(description="CSC154 secure chat relay server")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--malicious", action="store_true",
                        help="enable console commands that tamper with relayed messages")
    parser.add_argument("--log-file",
                        help="also write the log and full relayed packets (JSON) to this file")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        datefmt="%H:%M:%S")
    packet_log.setLevel(logging.INFO)
    if args.log_file:
        handler = logging.FileHandler(args.log_file, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        log.addHandler(handler)
        packet_log.addHandler(handler)
    else:
        packet_log.addHandler(logging.NullHandler())

    malicious_mode = args.malicious

    try:
        listener = socket.create_server((args.host, args.port))
    except OSError as error:
        raise SystemExit(f"Could not listen on {args.host}:{args.port}: {error}")

    # A short timeout lets Ctrl+C interrupt accept(), including on Windows.
    listener.settimeout(1.0)
    log.info("Relay listening on %s:%s", args.host, args.port)

    if malicious_mode:
        log.warning("MALICIOUS MODE: the relay will tamper with messages on request.")
        threading.Thread(target=run_console, daemon=True).start()

    try:
        while True:
            try:
                connection, address = listener.accept()
            except socket.timeout:
                continue
            connection.settimeout(None)
            threading.Thread(
                target=handle_client, args=(connection, address), daemon=True
            ).start()
    except KeyboardInterrupt:
        log.info("Shutting down.")
    finally:
        listener.close()


if __name__ == "__main__":
    main()
