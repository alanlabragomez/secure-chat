# CSC154 Secure Chat

This project sends encrypted and signed chat messages through a TCP relay.
Clients handle encryption, signing, verification, and decryption. The relay
looks up public keys and forwards encrypted packets.

The client, crypto module, and local tests are ready. The relay is still a
scaffold. You can run the local tests now and try the three-client demo once
the relay is implemented.

## Setup

Run these commands from the project folder.

### macOS and Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v test_crypto
```

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v test_crypto
```

On Windows, use `.\.venv\Scripts\python.exe` in place of `python` in the
client and server commands below.

The local tests cover a valid message, modified fields, wrong sender and
recipient keys, encrypted private key storage, replay, and TCP framing.

## Run the clients

After the relay is running on port 8001, open three terminals in the project
folder. On macOS or Linux, run `source .venv/bin/activate` in each terminal.
On Windows PowerShell, replace `python` below with `.\.venv\Scripts\python.exe`.
Run one client command per terminal.

```bash
python client.py Alice
python client.py Bob
python client.py Carol
```

Clients default to `127.0.0.1:8001`. Use `--host` and `--port` to change that.
Each client prompts for a password to create or unlock its private key.

Alice runs `/key Bob`, and Bob runs `/key Alice`. Compare each result with the
other person's `/fingerprint` output directly before typing `yes`. Then Alice
can send `/msg Bob Hello Bob`. Use `/help` for commands and `/quit` to exit.

Local keys and message counters live under `keys/`, which Git ignores.

## Relay protocol

Both sides use `send_message()` and `receive_message()` from `protocol.py`.
Packets are UTF-8 JSON with a four-byte unsigned big-endian length prefix.
The maximum JSON payload is 1 MiB.

| Type | Direction | Fields besides `type` |
| --- | --- | --- |
| `REGISTER` | Client to relay | `username`, `public_key` (PEM string) |
| `REGISTERED` | Relay to client | `username` |
| `KEY_REQUEST` | Client to relay | `username`, `request_id` |
| `KEY_RESPONSE` | Relay to client | `username`, `request_id`, `public_key` (PEM string) |
| `USER_LIST` | Relay to client | `users` (list of usernames) |
| `ERROR` | Relay to client | `message`, plus `request_id` for a failed key lookup |
| `CHAT` | Client through relay to recipient | `from`, `to`, `message_number`, `timestamp`, `encrypted_aes_key`, `nonce`, `ciphertext`, `signature` |

Send `REGISTERED` to the newly connected client before any other successful
registration packets. Echo the original `request_id` in key lookup replies.
For `CHAT`, check that `from` matches the registered connection and route by
`to`. Forward the complete packet unchanged. Serialize writes to each socket
so frames from different threads cannot overlap.

## Message security

Each message uses a fresh 256-bit AES key and a 12-byte nonce. AES-GCM encrypts
the message, RSA-OAEP wraps the AES key for the recipient, and RSA-PSS signs the
SHA-256 digest of these fields in this order:

```text
from|to|message_number|timestamp|encrypted_aes_key|nonce|ciphertext
```

The encrypted key, nonce, ciphertext, and signature are base64 strings. The
receiver checks the recipient and message number, verifies the signature,
decrypts the message, then saves the accepted counter before displaying it.
First-contact identity verification depends on comparing fingerprints directly.
The relay can see routing information, timing, and message sizes.

## Remaining work

- Relay owner: Implement the threaded server in `server.py`, including
  registration, public-key lookup, online-user updates, encrypted forwarding,
  ciphertext logging, and the required relay demonstrations.
- Together: Test with Alice, Bob, and Carol. Confirm that a normal message
  reaches Bob, that the relay logs ciphertext, and that clients reject the
  altered, misrouted, and replayed messages required by the handout.
- Together: Add the exact relay and demo commands to this README, record the
  two-minute video, and write the one-to-two-page report.
- Together: Submit the source ZIP and GitHub link. Leave runtime keys,
  passwords, and the instructor reference folder out of the ZIP.