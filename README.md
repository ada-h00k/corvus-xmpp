# corvus-xmpp

The XMPP backend for [Corvus](https://github.com/ada-h00k/Corvus) with OMEMO 2
and OMEMO 0.3 interoperability. It is a separate Rust program: Corvus starts it and talks to it over
the same JSON-RPC line protocol it uses for `corvus-cli` (Signal),
`corvus-matrix` (Matrix) and `corvus-irc` (IRC).

One account is one bare Jabber ID (`alice@example.org`). Corvus runs one
`jsonRpc` process per account.

## What works in 1.2

| Area | State |
| --- | --- |
| One account per bare JID, config survives restarts | yes |
| StartTLS, server discovery through SRV records or `--server host:port` | yes |
| Direct chats and MUC rooms | yes |
| Public MUC room list and creating rooms | yes, via service discovery (XEP-0045) |
| Server contact list (roster): load at login, roster pushes, add on chat start and accept, decline | yes |
| OMEMO 2 (`urn:xmpp:omemo:2`) for direct chats and rooms | yes, via `omemo-rs` |
| OMEMO 0.3 (`eu.siacs.conversations.axolotl`) | publish, receive in direct chats and rooms, direct send fallback |
| Attachments (XEP-0363 HTTP Upload, XEP-0447/0448 file sharing, XEP-0454 `aesgcm://`) | yes, encrypted with OMEMO, direct OMEMO 0.3 and confirmed plaintext |
| Plaintext send only with explicit permission | yes |
| Reconnect with backoff and re-join of rooms | yes |
| Own profile avatar (XEP-0084 PEP, vCard photo as fallback) | yes |
| Contact profile from vCard-temp (name and note) | yes |
| Reactions, edits, receipts, typing, polls | no |
| History from before the backend was started | no |

A feature Corvus asks for that is not in the list above is answered with an
error, not with a silent no-op.

## Encryption and plaintext

Outgoing messages are always encrypted with OMEMO 2 when at least one usable
OMEMO 2 device exists. If the contact only publishes OMEMO 0.3 devices, the
backend uses OMEMO 0.3 for direct chats. If no usable device exists (for
example, the contact has no OMEMO device or has not published keys), `send`
refuses the message with an error that starts with:

```
plaintext confirmation required: <reason>
```

Corvus shows this reason and asks the user. Only after the user confirms does
Corvus retry the same send with `allowPlaintext: true`. With
`allowPlaintext: true` the backend still sends encrypted if OMEMO is possible.
A per-account setting in Corvus ("Never send unencrypted") suppresses the
confirmation question and refuses unencrypted sends completely.

Attachments follow the same rule. With OMEMO 2 the file is uploaded twice as
ciphertext: AES-256-CBC-PKCS7 for the file-sharing element (XEP-0447/0448,
which QXmpp/Kaidan expects) and AES-256-GCM with an appended tag for the
`aesgcm://` URL (XEP-0454, used by Gajim and body-only fallbacks). The
file-sharing element and OOB URL travel inside the encrypted message. In
OMEMO 0.3 direct chats the `aesgcm://` URL is the body. Inbound CBC files
accept a 16-byte or 32-byte IV (QXmpp sends 32 bytes; the first 16 bytes are
used). Without usable OMEMO devices an attachment is uploaded unencrypted only
when `allowPlaintext: true` is given; otherwise the backend refuses it with
`plaintext confirmation required: <reason>`.

Attachments over 50 MiB or over the upload limit of the server are refused.
Inbound attachments from SFS/ESFS, `aesgcm://` bodies or OOB URLs and plain
SFS payloads are stored with `0600` metadata under the account directory
(`attachments/`); the decrypted bytes are cached there as well. Corvus fetches
them through `getAttachment` / `downloadAttachment`.

Attachment URLs must use `https://` and must not point to local or private
addresses (loopback, RFC 1918, link-local, multicast, IPv6 unique-local,
site-local, documentation, NAT64, 6to4, Teredo, IPv4-compatible/mapped and
similar ranges). The same checks apply to upload slots, redirects and OOB
URLs, and DNS answers are filtered before connecting. Proxies and automatic
redirects are disabled in the HTTP client. Inbound AES-256-CBC attachments
need a valid plaintext SHA-256 hash, else they are rejected. A ciphertext
SHA-256 hash is optional and checked when present. Stored attachment metadata
is bounded (1000 entries, 32 attachments per message; the oldest entries are
removed first). The upload slot request of an encrypted attachment uses a
generic file name with the original extension (`attachment.pdf`) and
`application/octet-stream`, so the server does not learn the full file name or
type; the real values travel inside the encrypted message. The extension in
the URL lets clients such as Gajim keep the extension when they save the file.

## Build

```sh
cargo build --release --locked
# -> target/release/corvus-xmpp
```

Rust 1.88 or newer.

The `omemo-rs` crates are vendored under `vendor/omemo-rs` from rev
`125e8a0ac3817a646ff8981bc4ab7fb182b333fa` with a fix for the OMEMO 2
associated-data order used by QXmpp/libomemo-c and python-twomemo.

## Use

1. Put `corvus-xmpp` somewhere on your `PATH`, or choose its path in Corvus.
2. Log in an account:

   ```sh
   CORVUS_XMPP_PASSWORD=secret corvus-xmpp login --jid alice@example.org
   ```

   Optional: `--server host:port` skips SRV discovery and connects to that
   server directly. Corvus passes the password in the environment, never on
   the command line.

3. In Corvus: **Accounts → XMPP → Add account …**.

Accounts live under `$CORVUS_XMPP_DATA_DIR`, else
`$XDG_DATA_HOME/corvus-xmpp/accounts/<hash>/`, with `0600` permissions for the
config and `0700` for the directories on Unix. If none of `CORVUS_XMPP_DATA_DIR`,
`XDG_DATA_HOME` or `HOME` is set, the backend refuses to run instead of using
a shared temporary directory. On non-Unix systems the owner-only ACLs are not
set by std; use a protected user profile directory. The OMEMO store is
`omemo.sqlite` in the same directory.

Corvus passes the secret that unlocks its history (the system keychain entry or
the user's passphrase) to the backend in `CORVUS_CLI_SECRET` (and the replaced
secret in `CORVUS_CLI_SECRET_PREVIOUS` after a passphrase change). When it is
set, `config.json` (which holds the XMPP password) is encrypted with the same
keyring scheme as `corvus-cli`: `<data dir>/keyring.enc` wraps a random master
key derived from the secret with Argon2id, and `config.json` is an
XChaCha20-Poly1305 frame whose purpose and account hash are authenticated.
Without the secret (a manual start from a terminal) the config stays plaintext
with mode `0600`; a keyring that exists without a secret is a hard error, and
plaintext configs from older versions are sealed on first use.

`corvus-xmpp logout -a <account>` removes the local account data. It does not
tell the server to close the session.

## Protocol

`corvus-xmpp` implements the `corvus-cli` backend contract:

- `--version`, `describe`, `login`, `logout`, `-o json listAccounts`
- `-a <account> jsonRpc`: JSON-RPC on stdin/stdout, one JSON object per line,
  logs on stderr
- notifications: `receive` (envelopes), `roomsChanged` and `contactsChanged`
- envelopes carry `source`, `sourceUuid`, `sourceName`, `timestamp`,
  `encrypted` (true when decrypted from OMEMO, false for plaintext) and
  `dataMessage`; unknown envelope fields are ignored by Corvus
- methods: `send` (optional `message` and `attachments` list of file paths,
  optional `allowPlaintext`), `listGroups`, `listContacts`, `acceptContact` /
  `declineContact` (pending requests are listed by `listContacts` with
  `isHidden: true`), `listPublicRooms` (rooms of the server's MUC service),
  `joinRoom` (`roomId`, optional `nick` and `name`), `createRoom` (`name`,
  optional `topic` and `nick`), `leaveRoom`,
  `getProfile` (returns `name`, `displayName`, `account` and the own avatar as
  base64 `avatar` when one is published), `updateProfile` (`avatar` is a path
  to a PNG image up to 1 MiB; `removeAvatar: true` disables the avatar),
  `getContactProfile` (reads the vCard-temp of a bare JID given as `recipient`
  and returns `name`, `username`, `address` and `about`), `getAvatar`,
  `listIdentities`, `trust` (`setIdentityTrust`), `getAttachment` /
  `downloadAttachment` (`id`, returns `{"data": "<base64>"}`),
  `deleteAttachment` (`id`)
- `listIdentities` returns stored OMEMO device fingerprints (`number` is the
  lower-case bare JID, `uuid` is `xmpp:<jid>`, `fingerprint` is the hex
  identity key, `trustLevel` is `TRUSTED_UNVERIFIED` or `UNTRUSTED`,
  `addedTimestamp` is in milliseconds). `safetyNumber` is empty because XMPP
  has no Signal safety-number format. New devices start in the pending state
  (`TRUSTED_UNVERIFIED`) and are never marked trusted automatically. `trust`
  takes `recipient` and either `trustLevel` (`UNTRUSTED` or
  `TRUSTED_UNVERIFIED`), `untrusted: true` or `trustAllKnownKeys: true`, with
  optional `deviceId` and `fingerprint` to select one device; an `UNTRUSTED`
  device is refused for inbound and outbound OMEMO. Incoming key exchanges from
  a device that was never seen are accepted only when the device id is listed
  in the sender's published OMEMO device list, and at most 64 device ids are
  remembered per JID. Roster pushes are accepted only from the account's own
  bare JID or its server domain.
- avatars are published with XEP-0084 on the PEP nodes
  `urn:xmpp:avatar:data` and `urn:xmpp:avatar:metadata` (item id is the SHA-1
  hash of the PNG). Servers with `mod_avatar` (ejabberd) mirror this into the
  vCard for XEP-0153 clients; `getProfile` reads PEP first and falls back to
  the vCard photo. Corvus scales the chosen picture to at most 96 px and sends
  it as PNG
- envelopes from attachments carry `dataMessage.attachments` entries with
  `id`, `contentType`, `filename`, `size` and optional `width` / `height`
- known contacts are kept in the server contact list (roster): the backend
  loads it at login, applies roster pushes, and adds a direct peer to the
  roster and subscribes to them when a chat starts (`send`) or a request is
  accepted (`acceptContact`). Incoming messages and subscription requests
  from senders that are not in the roster are listed as pending message
  requests (`isHidden: true`) until `acceptContact` or `declineContact`.
  Server components on the own server (such as `pubsub.example.org`) are not
  people: their presence subscriptions are confirmed automatically, their
  roster entries stay hidden, and their messages never create requests
- unsupported methods return an error

Conversation keys follow the Corvus convention: direct chats are
`xmpp:<lower-case bare JID>`, rooms are `g:<lower-case room JID>` (backend
group id is the room JID).

## Test

```sh
cargo test --locked
cargo fmt --check
cargo clippy --all-targets
```
