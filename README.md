# CSC154 Secure Chat

This project sends encrypted and signed chat messages through a TCP relay.
Clients handle encryption, signing, verification, and decryption. The relay
looks up public keys and forwards encrypted packets.

The relay reads only the `type`, `from`, and `to` fields. It never holds a
private key or an AES key, and it logs every packet it relays so you can see
that it only handles base64 ciphertext.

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

## Run the relay

In one terminal in the project folder:

```bash
python server.py --log-file relay.log
```

The relay listens on `127.0.0.1:8001` by default. Use `--host` and `--port` to
change that (for example `--host 0.0.0.0` to accept clients from other
machines). `--log-file` is optional. It saves the console log plus a full JSON
copy of every relayed packet. Press Ctrl+C to stop the relay.

Each relayed message is logged like this. Only routing fields and base64 data
are visible:

```text
RELAY from=Alice to=Bob delivered_to=Bob message_number=1 timestamp=1796000076
    ciphertext:        ZXWhjHKfWMDK7EYWUh6HXvfGVhfEysICHLaMYyICDgXp9fgn
    nonce:             53tYuZy0j5YDntVu
    encrypted_aes_key: UI8FLOLMTz1mRVgwC5ml5CCNvGg4m3EsUDx5PxN5a5UiHwiR... (344 chars)
    signature:         cynC46Y5adzmNxUT3QuM6eqyLHMZJXLol7I60XcrSwhN1t5j... (344 chars)
```

## Run the clients

After the relay is running, open three more terminals in the project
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

## Attack demonstrations (malicious relay)

Start the relay with `--malicious` instead:

```bash
python server.py --malicious --log-file relay.log
```

The relay then reads commands typed into its own terminal. Each command
changes only the next chat message. Before you start, make sure every client
has trusted the others' keys: Alice and Bob run `/key` for each other, and
Carol runs `/key Alice`. After typing a command in the relay terminal, have
Alice send `/msg Bob <text>`.

| Relay command | What the relay does | Client result |
| --- | --- | --- |
| `flip` | Flips one byte of the ciphertext | Bob: `[Rejected] Signature verification failed.` |
| `recipient Carol` | Changes the signed `to` field to Carol and delivers it to Carol | Carol: `[Rejected] Signature verification failed.` |
| `number` | Adds 1000 to the signed message number | Bob: `[Rejected] Signature verification failed.` |
| `number 1` | Sets the message number to 1, which Bob has already seen | Bob: `[Rejected] Replay rejected: message number was already reached.` |
| `misroute Carol` | Delivers Bob's message to Carol without changing it | Carol: `[Rejected] Message was addressed to a different recipient.` |
| `replay` | Resends the last normal message right away (no `/msg` needed) | Bob: `[Rejected] Replay rejected: message number was already reached.` |

A misrouted message cannot be read by Carol either way: its AES key is
encrypted for Bob's private key. `status` shows the armed attack, `clear`
disarms it, and `help` lists the commands. A rejected message is never
displayed and never advances the receiver's message counter, so normal
messages keep working afterward.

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

- Together: Run the three-client demo by hand in separate terminals and
  record the two-minute video.
- Together: Write the one-to-two-page report.
- Together: Submit the source ZIP and GitHub link. Leave runtime keys,
  passwords, and the instructor reference folder out of the ZIP.