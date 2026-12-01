# CSC154 Secure Chat

This project sends encrypted and signed chat messages through a TCP relay.
Clients handle encryption, signing, verification, and decryption. The relay
keeps an online public-key directory and forwards packets by recipient.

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

The commands below use the activated environment on macOS and Linux.
In Windows PowerShell, replace `python` with `.\.venv\Scripts\python.exe`.

The local tests cover a valid message, changes to signed fields, wrong keys,
encrypted private-key storage, replay after restart, and TCP framing.

## Run the relay

In the terminal used for setup, start the relay:

```bash
python server.py --log-file relay.log
```

The relay listens on `127.0.0.1:8001` by default. Use `--host` and `--port`
to change the listener address. The optional `--log-file` flag saves relay
activity and a JSON record of each chat packet the relay attempts to forward.
For normal chat messages, the log shows routing information and encrypted
packet fields. Press Ctrl+C to stop the relay.

## Run the clients

Open three more terminals in the project folder. On macOS or Linux, run
`source .venv/bin/activate` in each one. Run one client command per terminal:

```bash
python client.py Alice
python client.py Bob
python client.py Carol
```

Clients connect to `127.0.0.1:8001` by default. Use `--host` and `--port`
to change the destination. Each client prompts for a password to create or
unlock its private key.

Alice runs `/key Bob`, and Bob runs `/key Alice`. Compare each result
directly with the other client's `/fingerprint` output before typing `yes`.
Alice can then send `/msg Bob Hello Bob`. Bob should see the message marked
`[signature verified]`. Use `/help` to list commands and `/quit` to exit.

Local keys, trusted peer keys, and message counters live under `keys/`.
Run one client per username and keep its state across restarts.

## Relay demonstrations

Stop the normal relay and start the local demonstration relay:

```bash
python server.py --malicious --log-file relay.log
```

Reconnect all three clients. Run `/key Bob` in Alice's client and
`/key Alice` in Bob's and Carol's clients, confirming fingerprints where
prompted. Send one normal message from Alice to Bob so the relay has an
accepted delivery to replay.

Type `help` in the relay terminal for the demonstration commands. A packet
change applies to the next chat message. Replay resends the last normal
delivery immediately.

| Demonstration | Expected client result |
| --- | --- |
| Modified ciphertext | Bob rejects the signature. |
| Changed signed recipient | Carol rejects the signature. |
| Changed signed message number | Bob rejects the signature, or rejects the number first if it has already been reached. |
| Delivery to the wrong client | Carol rejects the recipient mismatch. |
| Replay of an accepted packet | Bob rejects the repeated message number. |

Rejected messages are never displayed and leave the receive counter unchanged.
Send another normal message afterward to confirm delivery still works.

## Relay protocol

Both sides use `send_message()` and `receive_message()` from `protocol.py`.
Each packet is UTF-8 JSON with a four-byte unsigned big-endian length prefix.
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

The relay sends `REGISTERED` before sending other packets to a newly
registered client. Key lookup replies echo the original `request_id`.
In normal mode, the relay checks that `from` matches the registered
connection and forwards the complete `CHAT` packet unchanged to `to`.
A per-socket lock keeps concurrent writes from mixing.

## Message security

Each message uses a fresh 256-bit AES key and a 12-byte nonce. AES-GCM
encrypts the message, RSA-OAEP wraps the AES key for the recipient, and
RSA-PSS signs the SHA-256 digest of these fields in order:

```text
from|to|message_number|timestamp|encrypted_aes_key|nonce|ciphertext
```

The encrypted key, nonce, ciphertext, and signature are base64 strings.
The receiver checks the recipient and message number, verifies the
signature, decrypts the message, and saves the accepted counter before
displaying the text. First-contact identity verification depends on
comparing fingerprints directly. The relay can see routing information,
timing, and message sizes.

## Submission (for CSC154 Project)

The source ZIP contains the application, local tests, this README, and
`requirements.txt`. Leave private keys, passwords, `.venv/`, runtime logs,
and instructor reference files out of the ZIP. Submit the report, video,
and GitHub repository link alongside the source ZIP.