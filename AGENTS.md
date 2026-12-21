# AGENTS.md

Instructions for contributors working on corvus-xmpp.

corvus-xmpp is the XMPP backend of [Corvus](https://github.com/ada-h00k/Corvus),
a desktop multi-messenger. It is a single Rust executable. Corvus starts it as
a separate process and talks to it over a JSON-RPC line protocol on stdin/stdout,
the same protocol it uses for `corvus-cli` (Signal), `corvus-matrix` (Matrix)
and `corvus-irc` (IRC). Read [README.md](README.md) first.

## Hard rules

1. **Reuse what exists.** Before adding something, check whether the standard
   library, a crate already in `Cargo.toml` or an existing helper does the job.
   Do not add a second implementation of the same thing.
2. **Rust only.** No other languages or native code in this repository, apart
   from what dependencies bring. Avoid `unsafe`.
3. **Code comments are in English.** This includes source comments, test names,
   log and error messages and docs.
4. **Commit messages must not name AI agents.** No `Co-Authored-By` trailers, no
   "Generated with …", no agent or vendor names. Write short English commit
   messages in the imperative mood that say what changed and why.
5. **Never weaken encryption.** A plaintext send needs explicit permission from
   the caller. No silent downgrade from OMEMO to plaintext.

## What this program is

- A backend that speaks the `corvus-cli` protocol for XMPP: `--version`,
  `describe`, `login`, `logout`, `-o json listAccounts` and
  `-a <account> jsonRpc`.
- One account per bare JID. Corvus starts one `jsonRpc` process per account.
- `stdout` of `jsonRpc` carries protocol lines only: one JSON object per line,
  written through `src/protocol.rs`. Logs go to `stderr`.
- Corvus is the intended client. Method names, parameters and envelope fields
  are a contract with it.

## Repository layout

| File | What it does |
|---|---|
| `src/main.rs` | Command line, `--version`, `describe`, `login`, `logout`, dispatch |
| `src/accounts.rs` | Account config on disk (hashed directory names, 0600/0700, XDG data dir) |
| `src/protocol.rs` | JSON-RPC line framing and error shape Corvus reads |
| `src/secrets.rs` | Login data encrypted at rest with `CORVUS_CLI_SECRET` (same keyring scheme as `corvus-cli`) |
| `src/envelope.rs` | XMPP messages to the `receive` envelope Corvus parses (pure, unit tested) |
| `src/xmpp.rs` | Connection, OMEMO 2, MUC state, RPC methods, reconnect |

## Contract with Corvus

- Account ids are lower-case bare JIDs (`alice@example.org`).
- Conversation keys: direct chats are `xmpp:<lower-case bare JID>`, rooms are
  `g:<lower-case room JID>` with the room JID as group id.
- Envelopes use `source`, `sourceUuid`, `sourceName`, `timestamp` (milliseconds),
  `encrypted` (true for OMEMO, false for plaintext) and `dataMessage` with
  `timestamp`, `message` and `groupInfo`. Unknown fields remain ignored by
  Corvus.
- Known contacts are the server roster entries. The backend loads the roster
  at login, applies roster pushes, and adds a direct peer to the roster with
  `presence subscribe` on `send` and `acceptContact`. Unknown direct senders
  are pending requests (`isHidden: true` in `listContacts`), never silently
  accepted contacts. Server components on the account's own server or its
  subdomains (domain-only JIDs such as `pubsub.example.org` or
  `upload.example.org`) are not contacts or requests: the backend confirms
  their presence subscriptions, hides their roster items and ignores their
  messages. OMEMO 2 SCE envelopes must name the same sender as the XMPP
  stanza.
- `listIdentities` exposes stored device fingerprints (`number`, `uuid`,
  `fingerprint`, `trustLevel`, `addedTimestamp`). `safetyNumber` is empty.
- The own profile avatar is published with XEP-0084 on the PEP nodes
  `urn:xmpp:avatar:data` and `urn:xmpp:avatar:metadata` (PNG, item id = SHA-1
  hash). `updateProfile` takes `avatar` (path to a PNG) or `removeAvatar: true`;
  `getProfile` returns the own avatar as base64 `avatar` and falls back to the
  vCard photo when PEP has none.
- `send` without `allowPlaintext: true` tries OMEMO first and fails with
  `plaintext confirmation required: <reason>` when no usable OMEMO device
  exists. With `allowPlaintext: true` it falls back to plaintext only when
  OMEMO is not possible; if OMEMO works, it still sends encrypted.
- `login` must not print anything except the account id on stdout. The password
  comes from `CORVUS_XMPP_PASSWORD`; never log it.
- Corvus passes its keychain/passphrase secret in `CORVUS_CLI_SECRET` (and the
  replaced secret in `CORVUS_CLI_SECRET_PREVIOUS`). When it is set, account
  configurations (including the XMPP password) are sealed with the keyring
  scheme in `src/secrets.rs`, like `corvus-cli`; do not add plaintext copies of
  data at rest or a second scheme. Without a secret (manual terminal start)
  files stay plaintext with `0600`; encrypted data without a secret is a hard
  error.
- New OMEMO devices are recorded as `Pending`, never as `Trusted`
  automatically. The `trust` method lets the user mark a device `Trusted` or
  `Untrusted`; an `Untrusted` device is refused for inbound and outbound OMEMO.
  Incoming key exchanges from an unseen device require the device id to be in
  the sender's published device list, and device ids are capped per JID.
- Unsupported methods return an error instead of a silent success.
- Account directory names are hashes; do not put JIDs in file or directory names.
