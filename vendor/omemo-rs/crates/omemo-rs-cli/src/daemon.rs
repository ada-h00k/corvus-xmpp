//! Long-running JSON Lines stdio daemon.
//!
//! An orchestrator (an LLM bot, anything that wants to
//! drive an OMEMO-encrypted XMPP session as a child process) spawns
//! `omemo-rs-cli daemon` and communicates with it line-by-line:
//!
//! * **stdin** — one JSON object per line, each a [`Command`].
//! * **stdout** — one JSON object per line, each an [`Event`].
//!   Events are line-buffered and flushed on every emit.
//! * **stderr** — `tracing` structured logs (filtered by
//!   `RUST_LOG`). Not part of the protocol; the orchestrator can
//!   log it for diagnostics.
//!
//! ## Lifecycle
//!
//!     stdin                              stdout
//!     ─────                              ──────
//!                                        {"event":"connecting", ...}
//!                                        {"event":"ready", "jid":"...", "device_id": ...}
//!     {"op":"send","peer":"bob@x", ...}  →
//!                                        {"event":"sent","id":"...","peer":"bob@x"}
//!                                        {"event":"message","from":"bob@x", ...}
//!     {"op":"shutdown"}                  →
//!                                        {"event":"goodbye"}
//!
//! Closing stdin (EOF) is equivalent to `{"op":"shutdown"}`.
//!
//! ## Phase 1 limitations (these go away in later phases)
//!
//! * **1:1 only** — MUC commands (`join_muc`, `send_muc`) are
//!   accepted but currently emit `error` events. Phase 2.
//! * **Sessions must already exist for fast-path send** — to
//!   bootstrap a brand new peer session, the orchestrator must
//!   issue `{"op":"bootstrap","peer":"...","device":N}` first.
//!   That command DOES drive a PEP bundle fetch which (per the
//!   tokio-xmpp single-consumer stream model) briefly blocks
//!   inbound stanza dispatch — a few inbound messages from other
//!   peers may be delayed for the duration of the fetch but are
//!   not lost (the underlying TCP buffer holds them).
//!
//! Stream Management resumption (XEP-0198) for transparent
//! reconnect on network blips is Phase 3 (production polish).

use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Daemon-wide start instant — set once on `Event::Ready`,
/// read by `Command::Status` to compute uptime. OnceLock so
/// the value is available from anywhere in the file without
/// threading it through every handler signature.
static STARTED_AT: OnceLock<Instant> = OnceLock::new();

/// Coarse connection state, surfaced in `Status` events.
/// `0 = online`, `1 = reconnecting`. tokio-xmpp's StanzaStream
/// performs XEP-0198 SM negotiation + auto-reconnect under the
/// hood (P3-6); the daemon just observes the resulting Online /
/// Disconnected events and flips this flag so `Status` responses
/// reflect what's happening on the wire.
static CONNECTION_STATE: AtomicU8 = AtomicU8::new(0);

const CONN_ONLINE: u8 = 0;
const CONN_RECONNECTING: u8 = 1;

fn connection_state_str() -> &'static str {
    match CONNECTION_STATE.load(Ordering::Relaxed) {
        CONN_RECONNECTING => "reconnecting",
        _ => "online",
    }
}

use anyhow::{anyhow, Context, Result};
use futures_util::StreamExt;
use omemo_doubleratchet::dh_ratchet::DhPrivProvider;
use omemo_pep::{
    bootstrap_and_save_active, bootstrap_and_save_active_oldmemo, caps_for_self, default_self_caps,
    encrypt_to_peer, encrypt_to_peer_oldmemo, encrypt_to_peers, fetch_bundle, fetch_device_list,
    fetch_old_bundle, fetch_old_device_list, inbound_kind, inbound_kind_oldmemo,
    install_identity_random, parse_encrypted_message, parse_signed_caps_sibling,
    publish_device_list, publish_my_bundle, publish_old_bundle, publish_old_device_list,
    receive_first_message, receive_first_message_oldmemo, receive_followup,
    receive_followup_oldmemo, replenish_opks, send_encrypted, send_encrypted_old,
    send_encrypted_old_with_caps, send_encrypted_with_caps, BareJid, Caps, Client, Device,
    DeviceList, DispatchError, EncryptedAny, Event as XmppEvent, InboundKind, InboundOldKind,
    InboundSpecLocks, MucRoom, OldDeviceList, PeerSpec, SignedCaps, Spec, Stanza, Store,
    TrustPolicy,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::metrics::{BackendLabel, DaemonMetrics, ErrorLabel};

const REPLENISH_TARGET: u32 = 100;

// ---------------------------------------------------------------------------
// Wire protocol
// ---------------------------------------------------------------------------

/// Inbound JSON command from stdin.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Command {
    /// Encrypt and send a UTF-8 chat body to a peer.
    ///
    /// `device` semantics:
    ///   * `Some(N)` → encrypt for device id N specifically. If
    ///     no session exists yet for `(peer, N)` the daemon
    ///     implicitly bootstraps via `fetch_bundle` + X3DH active
    ///     and attaches the resulting `KexCarrier` so the
    ///     receiver can run X3DH passive.
    ///   * `None` → multi-device fan-out: encrypt for **every**
    ///     device id we already have a session with for this
    ///     peer (XEP-0384 §4.6). If we have zero sessions yet,
    ///     fall back to `fetch_device_list` + bootstrap each
    ///     advertised device. The single emitted `<encrypted>`
    ///     stanza carries one `<key rid=N>` per device, so all
    ///     of alice's phones / laptops decrypt the same body.
    Send {
        /// Bare JID of the recipient.
        peer: String,
        /// Recipient device id. `None` (omitted on the wire) =
        /// fan out across all sessions.
        #[serde(default)]
        device: Option<u32>,
        /// Wire-format backend. Default `twomemo`.
        #[serde(default)]
        backend: BackendArg,
        /// Plaintext body (UTF-8). The daemon wraps this in an
        /// XEP-0420 SCE envelope for OMEMO 2 / hands raw bytes to
        /// the AEAD for OMEMO 0.3 — caller doesn't have to know.
        body: String,
        /// Optional opaque request id; echoed in the matching
        /// `sent` / `error` event so the orchestrator can correlate.
        #[serde(default)]
        id: Option<String>,
    },
    /// Join a MUC room as `nick`. The daemon sends presence,
    /// fetches each occupant's OMEMO devicelist (so subsequent
    /// `send_muc` knows which devices to encrypt for), and emits
    /// `muc_joined` with the resolved occupant→devices map.
    /// Currently OMEMO 2 only — Converse.js compatibility for
    /// OMEMO 0.3 MUC fan-out is on the v3 list.
    JoinMuc {
        /// `room@conference.localhost`-style bare JID of the room.
        room: String,
        /// Our nickname inside the room.
        nick: String,
        #[serde(default)]
        id: Option<String>,
    },
    /// Send an OMEMO-encrypted groupchat message to a previously
    /// `join_muc`-ed room. Encrypts once and fans out per device
    /// across every occupant's known devicelist.
    ///
    /// `backend` selects the wire format:
    ///   * `twomemo` (default) — OMEMO 2 / `urn:xmpp:omemo:2`,
    ///     SCE-wrapped, multi-recipient `<keys>`/`<key rid=…>`.
    ///   * `oldmemo` — OMEMO 0.3 / `eu.siacs.conversations.axolotl`
    ///     (Converse.js, Conversations, Gajim). Raw AEAD body, flat
    ///     `<key rid=…>` list, no envelope.
    SendMuc {
        room: String,
        body: String,
        #[serde(default)]
        backend: BackendArg,
        #[serde(default)]
        id: Option<String>,
    },
    /// Re-fetch every occupant's devicelist for a room (e.g. after
    /// you've seen new occupants join). The MVP `join_muc` only
    /// snapshots once at join time.
    ///
    /// `backend` selects which devicelist node to query — clients
    /// often only publish under one of the two. Default is
    /// `twomemo`; pass `oldmemo` when fanning out to Converse.js.
    RefreshMuc {
        room: String,
        #[serde(default)]
        backend: BackendArg,
        #[serde(default)]
        id: Option<String>,
    },
    /// Leave a MUC room.
    LeaveMuc {
        room: String,
        #[serde(default)]
        id: Option<String>,
    },
    /// Discover a peer's device list. Emits `device_list` event
    /// listing every device id the peer currently advertises on
    /// PEP. Useful for the orchestrator to know which devices to
    /// `bootstrap` against.
    Discover {
        peer: String,
        #[serde(default)]
        backend: BackendArg,
        #[serde(default)]
        id: Option<String>,
    },
    /// Get a one-shot status snapshot. Currently mostly just for
    /// liveness checking — emits a `status` event with the local
    /// JID, device id, and how many active sessions are stored.
    Status {
        #[serde(default)]
        id: Option<String>,
    },
    /// Set the trust state for a (peer, device). The
    /// orchestrator drives this in response to a `pending_trust`
    /// event (Manual policy) or any application-level "block
    /// this device" decision.
    SetTrust {
        peer: String,
        device: u32,
        state: TrustStateArg,
        #[serde(default)]
        id: Option<String>,
    },
    /// Force-replace the recorded IK for a device after an
    /// `ik_drift` event. The orchestrator must have verified
    /// the new fingerprint out-of-band. `new_ik_hex` is the
    /// 64-char hex of the new 32-byte Ed25519 IK pub — usually
    /// echoed from the drift event's `observed_fingerprint`
    /// field. The trust state goes back to `Trusted` (or the
    /// supplied `state`, if specified).
    ForceRetrust {
        peer: String,
        device: u32,
        new_ik_hex: String,
        #[serde(default = "default_trusted")]
        state: TrustStateArg,
        #[serde(default)]
        id: Option<String>,
    },
    /// Enumerate every device currently in Pending state — the
    /// queue an admin works through under Manual policy. Reply
    /// via `pending_trusts` event.
    ListPending {
        #[serde(default)]
        id: Option<String>,
    },
    /// Graceful shutdown: send `</stream:stream>`, drain pending
    /// events, exit. Closing stdin (EOF) has the same effect.
    Shutdown,
}

fn default_trusted() -> TrustStateArg {
    TrustStateArg::Trusted
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustStateArg {
    Pending,
    Trusted,
    Untrusted,
}

impl TrustStateArg {
    fn as_state(self) -> omemo_pep::TrustState {
        match self {
            TrustStateArg::Pending => omemo_pep::TrustState::Pending,
            TrustStateArg::Trusted => omemo_pep::TrustState::Trusted,
            TrustStateArg::Untrusted => omemo_pep::TrustState::Untrusted,
        }
    }
    #[allow(dead_code)] // wired when --trust-policy manual lands
    fn from_state(s: omemo_pep::TrustState) -> Self {
        match s {
            omemo_pep::TrustState::Pending => TrustStateArg::Pending,
            omemo_pep::TrustState::Trusted => TrustStateArg::Trusted,
            omemo_pep::TrustState::Untrusted => TrustStateArg::Untrusted,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendArg {
    /// Daemon picks the wire spec based on the peer's prior inbound
    /// (`InboundSpecLocks`); falls back to probing both PEP
    /// devicelists when nothing is locked. Default — callers that
    /// don't care which spec leaves the wire should leave this unset.
    #[default]
    Auto,
    /// OMEMO 2 (`urn:xmpp:omemo:2`).
    Twomemo,
    /// OMEMO 0.3 (`eu.siacs.conversations.axolotl`).
    Oldmemo,
}

/// One occupant + their OMEMO 2 devicelist as known to the daemon
/// at this point in time. Embedded in `muc_joined` /
/// `muc_refreshed` events.
#[derive(Debug, Clone, Serialize)]
pub struct MucOccupantInfo {
    /// Real bare JID (NOT the in-room nickname) — required for
    /// OMEMO since encryption keys are bound to the user's identity.
    pub real_jid: String,
    /// In-room nickname.
    pub nick: String,
    /// OMEMO 2 device ids advertised on the occupant's PEP node.
    pub devices: Vec<u32>,
}

/// Outbound JSON event emitted on stdout.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// Daemon has parsed args and started the connection attempt.
    Connecting { jid: String },
    /// Login + identity publish succeeded; daemon is now ready for
    /// commands. The orchestrator should wait for this before
    /// sending its first command.
    Ready { jid: String, device_id: u32 },
    /// An OMEMO message was successfully encrypted and sent to a
    /// peer. The `id` echoes the request id from the matching
    /// `send` command (if any).
    Sent {
        peer: String,
        device: u32,
        backend: BackendArg,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// An incoming OMEMO message was decrypted successfully.
    Message {
        from: String,
        device: u32,
        backend: BackendArg,
        body: String,
        /// ISO-8601 server timestamp from the SCE `<time>` envelope
        /// (OMEMO 2 only — empty for OMEMO 0.3 which has no
        /// envelope wrapping).
        #[serde(skip_serializing_if = "String::is_empty")]
        timestamp: String,
    },
    /// `join_muc` succeeded. `occupants` is the resolved
    /// `(real_jid, device_id)` list the daemon will encrypt to
    /// on subsequent `send_muc` (modulo new joins reflected via
    /// `muc_occupant_joined`).
    MucJoined {
        room: String,
        occupants: Vec<MucOccupantInfo>,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// A new occupant entered the room. The daemon has refreshed
    /// their devicelist (best-effort) and will include them on
    /// subsequent `send_muc`.
    MucOccupantJoined {
        room: String,
        nick: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        real_jid: Option<String>,
    },
    /// An occupant left the room.
    MucOccupantLeft { room: String, nick: String },
    /// An OMEMO-encrypted groupchat message was decrypted.
    MucMessage {
        room: String,
        from_real_jid: String,
        from_nick: String,
        device: u32,
        backend: BackendArg,
        body: String,
    },
    /// `leave_muc` completed.
    MucLeft {
        room: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// `refresh_muc` completed.
    MucRefreshed {
        room: String,
        occupants: Vec<MucOccupantInfo>,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// Result of a `discover` command.
    DeviceList {
        peer: String,
        backend: BackendArg,
        devices: Vec<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// Result of a `status` command. Beefed up in v3 with
    /// fields useful for orchestrator health probes.
    Status {
        jid: String,
        device_id: u32,
        /// Total session rows by backend.
        twomemo_sessions: u64,
        oldmemo_sessions: u64,
        /// Number of unconsumed OPKs in the local pool. The
        /// daemon's bundle-health timer auto-refills below
        /// `OPK_REFILL_THRESHOLD` (50), but this lets the
        /// orchestrator alert proactively if e.g. it's been
        /// 0 for several status calls.
        opk_pool_size: u32,
        /// Number of MUC rooms the daemon is currently joined
        /// in (`join_muc` issued, no `leave_muc`).
        joined_muc_count: usize,
        /// Daemon process uptime in seconds since `Ready`.
        uptime_secs: u64,
        /// Coarse connection state. Today the daemon is in the
        /// `main_loop` for the entire lifetime between Ready
        /// and Goodbye, so this is always `"online"` whenever
        /// a Status event fires; future `--reconnect` work
        /// (XEP-0198 stream resumption) will populate the
        /// `"reconnecting"` variant too.
        connection_state: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// A command failed. `id` echoes the request id of the failing
    /// command (when one was provided).
    Error {
        kind: String,
        detail: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// A peer device's identity key changed. Decryption of the
    /// inbound message that triggered this event was aborted
    /// (the OPK was NOT consumed; the session was NOT updated).
    /// Orchestrator must verify the new fingerprint out-of-band
    /// and either issue `force_retrust` to accept the new key
    /// or `set_trust` with `Untrusted` to permanently refuse.
    IkDrift {
        peer: String,
        device: u32,
        /// 64-char hex of the IK pub we previously recorded
        /// for this device.
        stored_fingerprint: String,
        /// 64-char hex of the IK pub the inbound `<key kex>`
        /// claims now. Echo this back as `new_ik_hex` in
        /// `force_retrust` to accept.
        observed_fingerprint: String,
    },
    /// First-sight of a peer device under Manual trust policy.
    /// The new device is recorded as `Pending`; subsequent
    /// inbound from it is decrypted normally (the consume-once
    /// OPK was already burned by the bootstrap KEX) but the
    /// orchestrator should prompt an operator to accept or
    /// reject before this device is allowed to receive
    /// outbound traffic from us.
    PendingTrust {
        peer: String,
        device: u32,
        ik_fingerprint: String,
    },
    /// Ack of a `set_trust` command.
    TrustSet {
        peer: String,
        device: u32,
        state: TrustStateArg,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// Ack of a `force_retrust` command.
    Retrusted {
        peer: String,
        device: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// Result of a `list_pending` query.
    PendingTrusts {
        entries: Vec<PendingTrustEntry>,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// SPEC §7.3 — a peer-device sent us a payload in a *lower-priority*
    /// OMEMO spec than we previously locked it to. The inbound was
    /// dropped without decryption (an active downgrade attacker could
    /// be coercing us off OMEMO 2 / Westron back to OMEMO 0.3). The
    /// orchestrator should treat this as a security signal — surface it
    /// to the operator and consider rotating the peer's trust state.
    SpecDowngradeBlocked {
        peer: String,
        device: u32,
        /// Spec we previously locked to for this peer-device.
        locked: String,
        /// Spec the dropped payload arrived in.
        observed: String,
    },
    /// SPEC §7.2 — a verified `<caps>` sibling element from `peer/device`
    /// caused us to renegotiate the spec lock. Informational; the next
    /// inbound from this device is expected in `spec`.
    SpecRenegotiated {
        peer: String,
        device: u32,
        spec: String,
    },
    /// A `<caps>` sibling element accompanied an inbound payload but
    /// failed signature verification (or sid binding / freshness). The
    /// underlying `<encrypted>` payload is still processed — the caps
    /// element is purely advisory — but the orchestrator may want to
    /// log this for active-attack detection.
    CapsVerifyFailed {
        peer: String,
        device: u32,
        detail: String,
    },
    /// XMPP stream ended (server side closed, network error, etc.).
    /// The daemon will exit shortly after this.
    Disconnected { reason: String },
    /// Stream came back online after a transient TCP drop —
    /// either via XEP-0198 stream resumption (state preserved,
    /// `resumed: true`) or a fresh bind (`resumed: false`,
    /// queued outbound stanzas were lost; the in-flight outbox
    /// covers Send commands but other stanzas would need to be
    /// re-issued by the orchestrator). The daemon stays alive
    /// across the disconnect — tokio-xmpp 5.x's StanzaStream
    /// worker does the SM negotiation + reconnect transparently.
    Reconnected { jid: String, resumed: bool },
    /// Final event before exit. Always emitted last.
    Goodbye,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingTrustEntry {
    pub peer: String,
    pub device: u32,
    pub ik_fingerprint: String,
    /// Unix epoch seconds.
    pub first_seen_at: i64,
}

// ---------------------------------------------------------------------------
// Daemon entry point
// ---------------------------------------------------------------------------

/// Configuration carved out of the top-level CLI args. Keeping
/// daemon-specific knobs in one struct so the function signature
/// stays manageable.
pub struct DaemonConfig {
    pub bare_jid: BareJid,
    pub password: String,
    pub store_path: std::path::PathBuf,
    pub insecure_tcp: Option<String>,
    pub starttls_addr: Option<String>,
    pub device_id_hint: Option<u32>,
    pub opk_count: u32,
    /// Applies on inbound `receive_first_message` (KEX) calls.
    /// `Manual` records new device as `Pending` and the daemon
    /// emits a `pending_trust` event after the body is decrypted;
    /// outbound `send` to that device fails with PeerPending
    /// until the orchestrator calls `set_trust`.
    pub trust_policy: TrustPolicy,
    /// Optional Prometheus exporter bind address. When set, the
    /// daemon serves `/metrics` over HTTP on this address.
    pub metrics_bind: Option<std::net::SocketAddr>,
}

pub async fn run(cfg: DaemonConfig) -> Result<()> {
    // stderr-side structured logging. Stdout is reserved for the
    // JSON event stream — DO NOT add a stdout-bound subscriber.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    emit(&Event::Connecting {
        jid: cfg.bare_jid.to_string(),
    })
    .await?;

    let mut store = open_store(&cfg.store_path)?;
    let device_id =
        ensure_local_identity(&cfg.bare_jid, &mut store, cfg.device_id_hint, cfg.opk_count)?;

    let mut client = connect(&cfg).await;
    await_online(&mut client).await?;
    announce_presence(&mut client).await?;
    publish_identity(&mut client, &store, device_id).await?;

    let _ = STARTED_AT.set(Instant::now());
    emit(&Event::Ready {
        jid: cfg.bare_jid.to_string(),
        device_id,
    })
    .await?;

    // P3-4 metrics. Disabled unless `--metrics-bind` is set.
    let metrics = DaemonMetrics::default();
    if let Some(bind) = cfg.metrics_bind {
        if let Err(e) = crate::metrics::serve_metrics(bind, metrics.clone()).await {
            // Non-fatal: log and continue without metrics.
            tracing::warn!(error = %e, "metrics server failed to start; continuing without");
        }
    }

    // Replay any sends a previous daemon process accepted but
    // didn't finish before crashing (P3-3 in-flight outbox).
    // We do this *synchronously* before launching the main
    // event loop / stdin reader: it's quick (one Send per
    // pending row), it preserves causal ordering, and it
    // avoids the nasty re-enqueue race where the replayed row
    // would get duplicated by the normal `Send` arm before
    // being dequeued.
    let mut rooms: HashMap<BareJid, MucRoom> = HashMap::new();
    // Keyed by (room, backend) so a single room can fan out
    // both an OMEMO 2 message and an OMEMO 0.3 message off
    // independently-cached devicelists.
    let mut occupants_cache: HashMap<(BareJid, omemo_pep::Backend), Vec<(BareJid, Vec<u32>)>> =
        HashMap::new();
    let pending = store.list_outbox().unwrap_or_default();
    // Replay sees an empty `InboundSpecLocks` — outbox entries already
    // carry a concrete backend, so `Auto` resolution doesn't fire here.
    // The real, mutating `spec_locks` lives in `main_loop` further down.
    let replay_spec_locks = InboundSpecLocks::new(default_self_caps());
    if !pending.is_empty() {
        tracing::info!(count = pending.len(), "replaying outbox entries");
        metrics.outbox_replays_total.inc_by(pending.len() as u64);
        for entry in pending {
            let rowid = entry.rowid.expect("listed outbox entry must carry rowid");
            let cmd = outbox_entry_to_command(entry);
            if let Err(e) = handle_command_inner(
                &cfg.bare_jid,
                &mut client,
                &mut store,
                device_id,
                &mut rooms,
                &mut occupants_cache,
                &replay_spec_locks,
                cmd,
                Some(rowid),
                &metrics,
            )
            .await
            {
                let _ = emit(&Event::Error {
                    kind: "outbox_replay".into(),
                    detail: e.to_string(),
                    id: None,
                })
                .await;
                metrics
                    .errors_total
                    .get_or_create(&ErrorLabel {
                        kind: "outbox_replay".into(),
                    })
                    .inc();
            }
        }
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(64);
    tokio::spawn(stdin_reader(cmd_tx.clone()));

    // Signal-driven shutdown — orchestrators send SIGTERM (kill,
    // systemd, container stop) to terminate cleanly; an
    // interactive shell sends SIGINT (Ctrl-C). Both translate
    // into the same `Command::Shutdown` the JSON Lines protocol
    // already handles, so the cleanup path stays singular.
    #[cfg(unix)]
    tokio::spawn(signal_listener(cmd_tx));
    #[cfg(not(unix))]
    {
        let _ = cmd_tx; // Windows path: stdin EOF is the only shutdown trigger.
    }

    let exit_reason = main_loop(
        &cfg.bare_jid,
        &mut client,
        &mut store,
        device_id,
        cmd_rx,
        &mut rooms,
        &mut occupants_cache,
        cfg.trust_policy,
        &metrics,
    )
    .await;

    // Try to close cleanly. send_end is best-effort.
    let _ = client.send_end().await;

    match exit_reason {
        ExitReason::Shutdown => {}
        ExitReason::StdinClosed => {}
        ExitReason::StreamEnded => {
            emit(&Event::Disconnected {
                reason: "xmpp stream ended".into(),
            })
            .await?;
        }
        ExitReason::Error(e) => {
            emit(&Event::Disconnected {
                reason: e.to_string(),
            })
            .await?;
        }
    }
    emit(&Event::Goodbye).await?;
    Ok(())
}

#[derive(Debug)]
enum ExitReason {
    Shutdown,
    StdinClosed,
    StreamEnded,
    #[allow(dead_code)]
    Error(anyhow::Error),
}

// ---------------------------------------------------------------------------
// Main event loop
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
/// How often the daemon checks bundle health. Cheap — counts
/// rows in the OPKs table, no network unless something needs
/// fixing. Production deployments can sit at 60s; under load
/// (lots of incoming KEXes) this might tick more often
/// reactively too.
const BUNDLE_HEALTH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Threshold below which the daemon proactively replenishes the
/// OPK pool. XEP-0384 §5.3.2 says ≥ 100 is normal; we trigger
/// refill at the half-life so a noisy bot can't deplete the
/// pool faster than the timer ticks.
const OPK_REFILL_THRESHOLD: u32 = 50;

/// SPK rotation cadence (XEP-0384 §5.3.2): rotate every ≥ 7 days.
/// Driven by the daemon's tick loop alongside bundle health.
/// Overridable per-process via `OMEMO_RS_SPK_ROTATION_SECS`
/// (integration tests set this to a few seconds).
const DEFAULT_SPK_ROTATION_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(7 * 24 * 3600);

fn spk_rotation_interval() -> std::time::Duration {
    match std::env::var("OMEMO_RS_SPK_ROTATION_SECS") {
        Ok(v) => match v.parse::<u64>() {
            Ok(n) if n >= 1 => std::time::Duration::from_secs(n),
            _ => DEFAULT_SPK_ROTATION_INTERVAL,
        },
        Err(_) => DEFAULT_SPK_ROTATION_INTERVAL,
    }
}

#[allow(clippy::too_many_arguments)]
async fn main_loop(
    own_jid: &BareJid,
    client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
    mut cmd_rx: mpsc::Receiver<Command>,
    rooms: &mut HashMap<BareJid, MucRoom>,
    occupants_cache: &mut HashMap<(BareJid, omemo_pep::Backend), Vec<(BareJid, Vec<u32>)>>,
    trust_policy: TrustPolicy,
    metrics: &DaemonMetrics,
) -> ExitReason {
    let mut bundle_health = tokio::time::interval(BUNDLE_HEALTH_INTERVAL);
    // The first tick fires immediately; we don't need a check
    // right after spawn because identity-publish already wrote
    // a fresh bundle.
    bundle_health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = bundle_health.tick().await;

    let mut spk_rotation = tokio::time::interval(spk_rotation_interval());
    spk_rotation.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Same first-tick-fires-immediately concern: identity-publish
    // already wrote a fresh SPK, no need to rotate the moment we
    // start.
    let _ = spk_rotation.tick().await;

    // SPEC §7 spec-lock dispatcher. In-memory; a daemon restart
    // resets locks to first-sight, but every inbound message also
    // carries a fresh signed-caps element (Day 5 outbound), so a
    // peer can re-establish their lock through the message stream
    // without any PEP round-trip.
    let mut spec_locks = InboundSpecLocks::new(default_self_caps());

    // DEFENSIVE (not a spec requirement): per-(sender_jid,
    // sender_device) OMEMO 0.3 KEX rate limiter. A buggy client
    // (we've seen iOS Monal do this) that misinterprets our
    // post-KEX `prekey='false'` follow-up as "session bad" will
    // re-issue KEX every few seconds, burning an OPK per attempt.
    // Each KEX consumes one of our 100 OPKs and we end up
    // republishing the bundle constantly. Cap at 5 KEXes per
    // (sender_jid, sender_device) per 30 seconds; drop any
    // overflow. Once the buggy client backs off or is fixed, the
    // window expires and the next KEX is accepted as normal.
    // Stored as `Vec<Instant>` per key, pruned on insert. v3 may
    // promote this to a persistent metric / orchestrator event.
    let mut kex_rate: HashMap<(BareJid, u32), Vec<Instant>> = HashMap::new();
    const KEX_RATE_LIMIT: usize = 5;
    const KEX_RATE_WINDOW: Duration = Duration::from_secs(30);

    loop {
        tokio::select! {
            _ = bundle_health.tick() => {
                if let Err(e) = check_bundle_health(client, store, own_device_id).await {
                    let _ = emit(&Event::Error {
                        kind: "bundle_health".into(),
                        detail: e.to_string(),
                        id: None,
                    }).await;
                    metrics.errors_total.get_or_create(&ErrorLabel { kind: "bundle_health".into() }).inc();
                }
                refresh_gauges(metrics, store, rooms.len());
            },
            _ = spk_rotation.tick() => {
                match rotate_and_republish_spk(client, store, own_device_id).await {
                    Ok(()) => { metrics.spk_rotations_total.inc(); }
                    Err(e) => {
                        let _ = emit(&Event::Error {
                            kind: "spk_rotation".into(),
                            detail: e.to_string(),
                            id: None,
                        }).await;
                        metrics.errors_total.get_or_create(&ErrorLabel { kind: "spk_rotation".into() }).inc();
                    }
                }
            },
            cmd = cmd_rx.recv() => match cmd {
                Some(Command::Shutdown) => return ExitReason::Shutdown,
                Some(cmd) => {
                    if let Err(e) = handle_command_inner(own_jid, client, store, own_device_id, rooms, occupants_cache, &spec_locks, cmd, None, metrics).await {
                        let _ = emit(&Event::Error {
                            kind: "command".into(),
                            detail: e.to_string(),
                            id: None,
                        }).await;
                        metrics.errors_total.get_or_create(&ErrorLabel { kind: "command".into() }).inc();
                    }
                }
                None => return ExitReason::StdinClosed,
            },
            event = client.next() => match event {
                Some(XmppEvent::Stanza(Stanza::Presence(presence))) => {
                    handle_presence(rooms, &presence).await;
                }
                Some(XmppEvent::Stanza(Stanza::Message(msg))) => {
                    // Inspect the *already-popped* `<message>` for an
                    // `<encrypted>` payload (OMEMO 2 or 0.3). If it
                    // doesn't carry one, drop. We must NOT call
                    // wait_for_encrypted_any here — that would loop
                    // back into client.next() and miss the message
                    // we just took off the queue.
                    let is_groupchat = matches!(msg.type_, xmpp_parsers::message::MessageType::Groupchat);
                    let parsed = match parse_encrypted_message(&msg) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = emit(&Event::Error {
                                kind: "parse".into(),
                                detail: format!("parse_encrypted_message: {e}"),
                                id: None,
                            }).await;
                            metrics.errors_total.get_or_create(&ErrorLabel { kind: "parse".into() }).inc();
                            continue;
                        }
                    };
                    let Some((sender_opt, encrypted_any)) = parsed else { continue };

                    // SPEC §7.2/§7.3 — gate the wire spec against the
                    // per-peer-device lock BEFORE we touch crypto, so
                    // an active downgrade attempt can't even consume an
                    // OPK. Only meaningful for 1:1 (groupchat path is
                    // its own dispatcher; spec is per-room not per-
                    // sender, so we skip the gate there for now).
                    let sender_device_for_gate = match &encrypted_any {
                        EncryptedAny::Twomemo(e) => e.sid,
                        EncryptedAny::Oldmemo(e) => e.sid,
                    };
                    if !is_groupchat {
                        if let Some(sender) = sender_opt.as_ref() {
                            match spec_locks.observe(sender, sender_device_for_gate, &encrypted_any) {
                                Ok(_locked) => {},
                                Err(DispatchError::Downgrade { jid, device_id, locked, observed }) => {
                                    let _ = emit(&Event::SpecDowngradeBlocked {
                                        peer: jid,
                                        device: device_id,
                                        locked: format!("{:?}", locked),
                                        observed: format!("{:?}", observed),
                                    }).await;
                                    metrics.errors_total.get_or_create(&ErrorLabel { kind: "spec_downgrade".into() }).inc();
                                    continue;
                                }
                                Err(other) => {
                                    let _ = emit(&Event::Error {
                                        kind: "spec_observe".into(),
                                        detail: other.to_string(),
                                        id: None,
                                    }).await;
                                    continue;
                                }
                            }

                            // Look for a sibling signed-caps payload
                            // and (best-effort) verify it under the
                            // sender's known IK_ed. A failure is
                            // non-fatal — caps are advisory; the
                            // underlying <encrypted> still processes.
                            if let Ok(Some(caps)) = parse_signed_caps_sibling(&msg) {
                                handle_inbound_caps(
                                    store,
                                    sender,
                                    sender_device_for_gate,
                                    &encrypted_any,
                                    &caps,
                                    &mut spec_locks,
                                ).await;
                            }
                        }
                    }

                    // DEFENSIVE rate limit (not a spec requirement):
                    // drop oldmemo KEXes when the same (sender_jid,
                    // sender_device) has fired more than KEX_RATE_LIMIT
                    // KEXes in the last KEX_RATE_WINDOW. Prevents a
                    // buggy client's OPK-burn loop from draining our
                    // pre-key pool. See the `kex_rate` declaration
                    // above for the full rationale.
                    if !is_groupchat {
                        if let Some(sender) = sender_opt.as_ref() {
                            // Detect KEX-bearing oldmemo inbounds: any
                            // `<key>` for our device has `prekey=true`.
                            let is_old_kex = if let EncryptedAny::Oldmemo(ref e) = encrypted_any {
                                e.keys.iter().any(|k| k.rid == own_device_id && k.prekey)
                            } else {
                                false
                            };
                            if is_old_kex {
                                let key = (sender.clone(), sender_device_for_gate);
                                let now = Instant::now();
                                let entry = kex_rate.entry(key.clone()).or_default();
                                entry.retain(|t| now.duration_since(*t) <= KEX_RATE_WINDOW);
                                if entry.len() >= KEX_RATE_LIMIT {
                                    tracing::warn!(
                                        peer = %sender,
                                        device = sender_device_for_gate,
                                        recent = entry.len(),
                                        window_s = KEX_RATE_WINDOW.as_secs(),
                                        "DEFENSIVE rate limit: dropping oldmemo KEX (OPK-burn protection)"
                                    );
                                    metrics.errors_total.get_or_create(&ErrorLabel { kind: "kex_rate_limit".into() }).inc();
                                    continue;
                                }
                                entry.push(now);
                            }
                        }
                    }

                    let result = if is_groupchat {
                        handle_inbound_muc(own_jid, client, store, own_device_id, rooms, &msg, sender_opt.as_ref(), encrypted_any, trust_policy, metrics).await
                    } else {
                        handle_inbound(own_jid, client, store, own_device_id, sender_opt, encrypted_any, trust_policy, metrics).await
                    };
                    if let Err(e) = result {
                        // Distinguish IK-drift from other inbound
                        // failures so the orchestrator can route
                        // it to a re-trust workflow rather than
                        // generic error noise.
                        let downcast = e.downcast_ref::<omemo_pep::StoreFlowError>();
                        match downcast {
                            Some(omemo_pep::StoreFlowError::IkMismatch {
                                jid, device_id, stored_hex, got_hex,
                            }) => {
                                let _ = emit(&Event::IkDrift {
                                    peer: jid.clone(),
                                    device: *device_id,
                                    stored_fingerprint: stored_hex.clone(),
                                    observed_fingerprint: got_hex.clone(),
                                }).await;
                                metrics.ik_drift_total.inc();
                            }
                            _ => {
                                let _ = emit(&Event::Error {
                                    kind: "inbound".into(),
                                    detail: e.to_string(),
                                    id: None,
                                }).await;
                                metrics.errors_total.get_or_create(&ErrorLabel { kind: "inbound".into() }).inc();
                            }
                        }
                    }
                }
                Some(XmppEvent::Online { bound_jid, resumed }) => {
                    // tokio-xmpp emits Online both on initial bind
                    // and on every reconnect (XEP-0198 resume or
                    // fresh-bind). The first one already triggered
                    // our `Ready` event before the loop started, so
                    // anything here is a reconnect.
                    //
                    // Note: `Disconnected` is never surfaced by the
                    // c2s Client — its Stream impl silently maps
                    // `StreamEvent::Suspended` to `continue` and
                    // only emits `Online { resumed: true|false }`
                    // when the worker either resumes or rebinds.
                    // The reconnect-was-happening state therefore
                    // stays implicit until this event fires.
                    CONNECTION_STATE.store(CONN_ONLINE, Ordering::Relaxed);
                    let _ = emit(&Event::Reconnected {
                        jid: bound_jid.to_string(),
                        resumed,
                    })
                    .await;
                }
                Some(XmppEvent::Disconnected(err)) => {
                    // Currently unreachable for c2s Clients (see
                    // comment above) but keep the arm so we don't
                    // silently swallow it if tokio-xmpp ever starts
                    // emitting it.
                    let _ = emit(&Event::Disconnected {
                        reason: err.to_string(),
                    })
                    .await;
                    return ExitReason::StreamEnded;
                }
                Some(XmppEvent::Stanza(_)) => continue,
                None => return ExitReason::StreamEnded,
            }
        }
    }
}

/// Refresh gauges that need a poll. Called from the
/// bundle-health tick (≈ once per minute in production), or
/// after MUC join/leave.
fn refresh_gauges(metrics: &DaemonMetrics, store: &Store, joined_mucs: usize) {
    if let Ok(n) = store.count_unconsumed_opks() {
        metrics.opk_pool_size.set(n as i64);
    }
    metrics.joined_mucs.set(joined_mucs as i64);
    if let Ok(rows) = store.list_outbox() {
        metrics.outbox_pending.set(rows.len() as i64);
    }
    // omemo-session doesn't expose a `count_sessions(backend)`;
    // we'd need a small addition. Leave active_sessions as 0
    // for now — the more useful metrics here are the counters.
}

/// Proactive bundle maintenance — invoked on a timer.
///
/// Reads the unconsumed-OPK count from the store. If we're below
/// `OPK_REFILL_THRESHOLD`, top up to 100 (matches the default
/// install pool size) and republish the bundle so peers see the
/// new public halves. No-op when the pool is healthy.
///
/// Why this exists: the reactive refill paths (one per inbound
/// KEX) only fire AFTER an OPK has been consumed. Under
/// peer-fanout load (e.g. a fresh group of users all bootstrap
/// against this bot in the same minute) the pool could drain
/// faster than the publish-republish RTT. Then the next peer's
/// bundle fetch hits an empty `<prekeys>` and X3DH passive
/// fails. The 60s timer caps the worst-case window.
/// Mint a fresh signed prekey, mark the previous one as
/// replaced, and publish the new bundle to PEP. Old SPK rows
/// stay in the store so peers that bootstrapped against the
/// previous `spk_id` can still finish their KEX (the bundle's
/// "current" pointer just moves forward).
///
/// Republishes both OMEMO 2 and OMEMO 0.3 bundles so dual-stack
/// peers all see the new public halves.
async fn rotate_and_republish_spk(
    client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
) -> anyhow::Result<()> {
    let mut spk_priv = [0u8; 32];
    let mut sig_nonce = [0u8; 64];
    OsRng.fill_bytes(&mut spk_priv);
    OsRng.fill_bytes(&mut sig_nonce);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let new_spk = store
        .rotate_spk(spk_priv, sig_nonce, now)
        .map_err(|e| anyhow::anyhow!("rotate_spk: {e}"))?;
    tracing::info!(spk_id = new_spk.id, "SPK rotated; republishing bundle");
    publish_my_bundle(store, client, own_device_id)
        .await
        .map_err(|e| anyhow::anyhow!("publish_my_bundle: {e}"))?;
    let old_bundle = omemo_pep::old_bundle_from_store(store)
        .map_err(|e| anyhow::anyhow!("old_bundle_from_store: {e}"))?;
    publish_old_bundle(client, own_device_id, &old_bundle)
        .await
        .map_err(|e| anyhow::anyhow!("publish_old_bundle: {e}"))?;
    Ok(())
}

async fn check_bundle_health(
    client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
) -> anyhow::Result<()> {
    let unconsumed = store
        .count_unconsumed_opks()
        .map_err(|e| anyhow::anyhow!("count_unconsumed_opks: {e}"))?;
    if unconsumed >= OPK_REFILL_THRESHOLD {
        return Ok(());
    }
    tracing::info!(
        unconsumed,
        threshold = OPK_REFILL_THRESHOLD,
        "OPK pool below threshold; replenishing"
    );
    let added = replenish_opks(store, REPLENISH_TARGET, &mut OsRng)
        .map_err(|e| anyhow::anyhow!("replenish_opks: {e}"))?;
    tracing::info!(added, "OPKs replenished");
    publish_my_bundle(store, client, own_device_id)
        .await
        .map_err(|e| anyhow::anyhow!("publish_my_bundle: {e}"))?;
    // Also republish the OMEMO 0.3 bundle so dual-namespace
    // peers see the refilled pool too.
    let old_bundle = omemo_pep::old_bundle_from_store(store)
        .map_err(|e| anyhow::anyhow!("old_bundle_from_store: {e}"))?;
    publish_old_bundle(client, own_device_id, &old_bundle)
        .await
        .map_err(|e| anyhow::anyhow!("publish_old_bundle: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
/// SPEC §4.3 — verify a sibling `<caps>` element under the sender's
/// trusted IK_ed and renegotiate the spec lock from the verified caps.
/// Best-effort: caps are advisory, so we never abort the underlying
/// `<encrypted>` processing on caps failure — the worst case is we
/// stay on the previously-locked spec.
///
/// Three outcomes:
///   * No trusted IK on file for `(sender, device)` — skip silently
///     (we'll see the caps on the next inbound after the device is
///     trusted, and `InboundSpecLocks::observe` is keeping us safe in
///     the meantime).
///   * IK present + caps verifies — call `renegotiate` and emit
///     `SpecRenegotiated`.
///   * IK present + caps verify fails — emit `CapsVerifyFailed`,
///     keep the existing lock.
async fn handle_inbound_caps(
    store: &Store,
    sender: &BareJid,
    sender_device: u32,
    encrypted_any: &EncryptedAny,
    caps: &SignedCaps,
    spec_locks: &mut InboundSpecLocks,
) {
    let trusted = match store.trusted_device(sender.as_str(), sender_device) {
        Ok(Some(t)) => t,
        _ => return, // unknown device — defer until first-trust establishes IK
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Err(e) = caps.verify(
        sender_device,
        &trusted.ik_pub,
        Some(now),
        omemo_pep::CAPS_MAX_SKEW_SECS,
    ) {
        let _ = emit(&Event::CapsVerifyFailed {
            peer: sender.to_string(),
            device: sender_device,
            detail: e.to_string(),
        })
        .await;
        return;
    }

    // Build a Caps set from what the signed-caps element claims plus
    // the spec the message itself just spoke (which is always implicit
    // in a Westron-aware peer's ambient capability set).
    let mut peer_specs: Vec<Spec> = Vec::with_capacity(3);
    peer_specs.push(spec_of_payload(encrypted_any));
    if caps.also_speaks_omemo_2 {
        peer_specs.push(Spec::Omemo2);
    }
    if caps.also_speaks_omemo_03 {
        peer_specs.push(Spec::Omemo03);
    }
    // A signed-caps-bearing peer is itself Westron-aware — only Westron
    // clients emit this element. Add it to the peer's effective specs.
    peer_specs.push(Spec::Westron);
    let peer_caps = Caps::new(peer_specs);

    match spec_locks.renegotiate(sender, sender_device, &peer_caps) {
        Ok(spec) => {
            let _ = emit(&Event::SpecRenegotiated {
                peer: sender.to_string(),
                device: sender_device,
                spec: format!("{:?}", spec),
            })
            .await;
        }
        Err(_) => {
            // No common spec — keep prior lock, no action.
        }
    }
}

fn spec_of_payload(p: &EncryptedAny) -> Spec {
    match p {
        EncryptedAny::Twomemo(_) => Spec::Omemo2,
        EncryptedAny::Oldmemo(_) => Spec::Omemo03,
    }
}

async fn handle_inbound(
    own_jid: &BareJid,
    client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
    sender_jid_opt: Option<BareJid>,
    encrypted_any: EncryptedAny,
    trust_policy: TrustPolicy,
    metrics: &DaemonMetrics,
) -> Result<()> {
    let sender_jid = sender_jid_opt.ok_or_else(|| anyhow!("inbound message has no `from` JID"))?;

    match encrypted_any {
        EncryptedAny::Twomemo(encrypted) => {
            let sender_device = encrypted.sid;
            let kind = inbound_kind(&encrypted, own_jid.as_str(), own_device_id)
                .context("classify inbound (twomemo)")?;
            let was_kex = matches!(kind, InboundKind::Kex);
            let recovered = match kind {
                InboundKind::Kex => receive_first_message(
                    store,
                    &encrypted,
                    own_jid.as_str(),
                    own_device_id,
                    own_jid.as_str(),
                    sender_jid.as_str(),
                    sender_device,
                    trust_policy,
                    random_priv_provider(16),
                )?,
                InboundKind::Follow => receive_followup(
                    store,
                    &encrypted,
                    own_jid.as_str(),
                    own_device_id,
                    own_jid.as_str(),
                    sender_jid.as_str(),
                    sender_device,
                    random_priv_provider(16),
                )?,
            };
            // Refill OPKs if a KEX consumed one.
            let _ = replenish_opks(store, REPLENISH_TARGET, &mut OsRng);
            // KEX consumed an OPK; the PEP-advertised bundle now
            // contains a stale entry. Republish so the next peer
            // doesn't pick the burned id and fail X3DH.
            if was_kex {
                match publish_my_bundle(store, client, own_device_id).await {
                    Ok(_) => tracing::info!("post-KEX republish: OMEMO 2 bundle OK"),
                    Err(e) => tracing::warn!(error=%e, "post-KEX republish: OMEMO 2 bundle FAILED"),
                }
                match omemo_pep::old_bundle_from_store(store) {
                    Ok(old_bundle) => {
                        match publish_old_bundle(client, own_device_id, &old_bundle).await {
                            Ok(_) => tracing::info!("post-KEX republish: OMEMO 0.3 bundle OK"),
                            Err(e) => {
                                tracing::warn!(error=%e, "post-KEX republish: OMEMO 0.3 bundle FAILED")
                            }
                        }
                    }
                    Err(e) => tracing::warn!(error=%e, "old_bundle_from_store FAILED"),
                }
            }
            emit(&Event::Message {
                from: sender_jid.to_string(),
                device: sender_device,
                backend: BackendArg::Twomemo,
                body: recovered.body,
                timestamp: recovered.timestamp,
            })
            .await?;
            metrics
                .received_total
                .get_or_create(&BackendLabel { backend: "twomemo" })
                .inc();
            if was_kex {
                emit_pending_trust_if_needed(store, &sender_jid, sender_device, metrics).await;
            }
        }
        EncryptedAny::Oldmemo(encrypted) => {
            let sender_device = encrypted.sid;
            // Diagnostic: when an oldmemo KEX comes in, dig out the
            // prekey id Monal-iOS is referencing so we can correlate
            // against our store's unconsumed pool. Useful for hunting
            // "X3DH header references unavailable pre key" loops.
            if let Some(key) = encrypted.keys.iter().find(|k| k.rid == own_device_id) {
                if key.prekey {
                    if let Ok((pk_id, spk_id, _, _, _)) =
                        omemo_oldmemo::parse_key_exchange(&key.data)
                    {
                        tracing::info!(
                            sender_jid = %sender_jid,
                            sender_device,
                            pk_id,
                            spk_id,
                            "oldmemo inbound KEX referenced OPK"
                        );
                    }
                }
            }
            let kind = inbound_kind_oldmemo(&encrypted, own_device_id)
                .context("classify inbound (oldmemo)")?;
            let was_kex = matches!(kind, InboundOldKind::Kex);
            let body_bytes = match kind {
                InboundOldKind::Kex => {
                    // Need sender's IK in Ed25519 form — fetch the
                    // sender's bundle. (PEP fetch caveat in
                    // module docstring.)
                    let bundle = fetch_old_bundle(client, Some(sender_jid.clone()), sender_device)
                        .await
                        .context("fetch sender oldmemo bundle for IK")?;
                    receive_first_message_oldmemo(
                        store,
                        &encrypted,
                        own_device_id,
                        sender_jid.as_str(),
                        sender_device,
                        bundle.identity_key_ed,
                        trust_policy,
                        random_priv_provider(16),
                    )?
                }
                InboundOldKind::Follow => receive_followup_oldmemo(
                    store,
                    &encrypted,
                    own_device_id,
                    sender_jid.as_str(),
                    sender_device,
                    random_priv_provider(16),
                )?,
            };
            let _ = replenish_opks(store, REPLENISH_TARGET, &mut OsRng);
            // KEX consumed an OPK; republish both bundles so the
            // PEP-advertised set matches the unconsumed pool (otherwise
            // the next peer hits "header references unavailable pre key").
            if was_kex {
                match publish_my_bundle(store, client, own_device_id).await {
                    Ok(_) => tracing::info!("post-oldKEX republish: OMEMO 2 bundle OK"),
                    Err(e) => {
                        tracing::warn!(error=%e, "post-oldKEX republish: OMEMO 2 bundle FAILED")
                    }
                }
                match omemo_pep::old_bundle_from_store(store) {
                    Ok(old_bundle) => {
                        match publish_old_bundle(client, own_device_id, &old_bundle).await {
                            Ok(_) => tracing::info!("post-oldKEX republish: OMEMO 0.3 bundle OK"),
                            Err(e) => {
                                tracing::warn!(error=%e, "post-oldKEX republish: OMEMO 0.3 bundle FAILED")
                            }
                        }
                    }
                    Err(e) => tracing::warn!(error=%e, "old_bundle_from_store FAILED"),
                }
                // (Note: an earlier version of this code sent an empty
                // ZWJ "session-confirm follow-up" to dodge a Monal-iOS
                // retry loop. That loop was actually a symptom of two
                // bugs we've since fixed — `prekey="false"` missing on
                // outbound key entries, and the OMEMO 0.3 AssociatedData
                // role-swap missing. With both real fixes landed, the
                // application-level reply (the next `Send` from the
                // orchestrator) is enough to confirm the session, and
                // sending an extra ZWJ surfaces as a visible empty
                // bubble in some Monal builds. Drop the follow-up.)
            }
            let body = String::from_utf8(body_bytes)
                .map_err(|e| anyhow!("oldmemo body not UTF-8: {e}"))?;
            // XEP-0384 §4.3: a missing `<payload>` decodes to an empty
            // body and is used by Monal/Conversations to pre-establish
            // sessions without surfacing chat traffic. Session bootstrap
            // already happened above; suppress the Message event so the
            // orchestrator doesn't see a phantom empty inbound.
            if !body.is_empty() {
                emit(&Event::Message {
                    from: sender_jid.to_string(),
                    device: sender_device,
                    backend: BackendArg::Oldmemo,
                    body,
                    timestamp: String::new(),
                })
                .await?;
                metrics
                    .received_total
                    .get_or_create(&BackendLabel { backend: "oldmemo" })
                    .inc();
            }
            if was_kex {
                emit_pending_trust_if_needed(store, &sender_jid, sender_device, metrics).await;
            }
        }
    }
    Ok(())
}

/// Best-effort enqueue of a 1:1 send into the outbox. Returns
/// the rowid the daemon should pass to `dequeue_outbox` after
/// the fan-out succeeds. `None` on store error — we don't fail
/// the send just because the outbox couldn't record it.
fn enqueue_send_outbox(
    store: &mut Store,
    peer: &str,
    device: Option<u32>,
    backend: BackendArg,
    body: &str,
    request_id: Option<&str>,
) -> Option<i64> {
    let entry = omemo_pep::OutboxEntry {
        rowid: None,
        kind: omemo_pep::OutboxKind::Direct,
        peer: peer.to_string(),
        device_id: device,
        backend: match backend {
            BackendArg::Twomemo => omemo_pep::Backend::Twomemo,
            BackendArg::Oldmemo => omemo_pep::Backend::Oldmemo,
            BackendArg::Auto => unreachable!("outbox enqueue requires a resolved backend"),
        },
        body: body.to_string(),
        request_id: request_id.map(|s| s.to_string()),
        queued_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    };
    match store.enqueue_outbox(&entry) {
        Ok(rowid) => Some(rowid),
        Err(e) => {
            tracing::warn!(error = %e, "outbox enqueue failed; proceeding without persistence");
            None
        }
    }
}

/// Convert a stored outbox row into the `Command` shape the
/// daemon's normal handler understands. Used by the synchronous
/// replay path in `daemon::run` — each row's persisted rowid is
/// passed alongside via the `replay_rowid` hint so
/// `handle_command_inner` dequeues *that* row on success rather
/// than enqueuing a duplicate.
fn outbox_entry_to_command(entry: omemo_pep::OutboxEntry) -> Command {
    let backend_arg = match entry.backend {
        omemo_pep::Backend::Twomemo => BackendArg::Twomemo,
        omemo_pep::Backend::Oldmemo => BackendArg::Oldmemo,
    };
    match entry.kind {
        omemo_pep::OutboxKind::Direct => Command::Send {
            peer: entry.peer,
            device: entry.device_id,
            backend: backend_arg,
            body: entry.body,
            id: entry.request_id,
        },
        omemo_pep::OutboxKind::Muc => Command::SendMuc {
            room: entry.peer,
            body: entry.body,
            backend: backend_arg,
            id: entry.request_id,
        },
    }
}

/// After a KEX bootstrap, if the device's recorded trust state
/// is `Pending` (i.e. we ran under `--trust-policy manual`),
/// emit a `pending_trust` event so the orchestrator can prompt
/// an operator. Best-effort: failures here don't abort the
/// inbound — the body has already been delivered.
async fn emit_pending_trust_if_needed(
    store: &Store,
    peer_jid: &BareJid,
    device: u32,
    metrics: &DaemonMetrics,
) {
    let trusted = match store.trusted_device(peer_jid.as_str(), device) {
        Ok(Some(t)) => t,
        _ => return,
    };
    if !matches!(trusted.state, omemo_pep::TrustState::Pending) {
        return;
    }
    let _ = emit(&Event::PendingTrust {
        peer: peer_jid.to_string(),
        device,
        ik_fingerprint: hex_encode(&trusted.ik_pub),
    })
    .await;
    metrics.pending_trust_total.inc();
}

// ---------------------------------------------------------------------------
// Command dispatch
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
/// `replay_rowid = Some(_)` means this command came from the
/// outbox replay path and the row already exists in the store —
/// skip enqueue, dequeue *that* rowid on success. `None` is the
/// normal stdin path: enqueue on entry, dequeue on success.
/// Resolve `BackendArg::Auto` to a concrete wire spec for outbound
/// to `peer_jid`. Strategy:
///
///   1. Consult `spec_locks` — if any of `peer_jid`'s devices have a
///      previously-locked spec, use the highest-priority one (single-
///      spec-per-peer in practice; Westron > OMEMO 2 > OMEMO 0.3 if
///      mixed). This is the inbound-driven path that covers reply
///      flows.
///   2. Probe the peer's PEP devicelist nodes in priority order; the
///      first that resolves wins. Covers outbound-first sends to peers
///      we've never heard from.
///   3. Both probes fail → return an error (peer publishes no OMEMO
///      devicelist on either spec).
async fn resolve_auto_backend(
    peer_jid: &BareJid,
    spec_locks: &InboundSpecLocks,
    client: &mut Client,
) -> Result<BackendArg> {
    if let Some(spec) = spec_locks.lookup_peer(peer_jid) {
        return Ok(match spec {
            Spec::Westron | Spec::Omemo2 => BackendArg::Twomemo,
            Spec::Omemo03 => BackendArg::Oldmemo,
        });
    }
    let twomemo_err = match fetch_device_list(client, Some(peer_jid.clone())).await {
        Ok(_) => return Ok(BackendArg::Twomemo),
        Err(e) => e,
    };
    let oldmemo_err = match fetch_old_device_list(client, Some(peer_jid.clone())).await {
        Ok(_) => return Ok(BackendArg::Oldmemo),
        Err(e) => e,
    };
    Err(anyhow!(
        "peer {peer_jid} publishes neither OMEMO 2 nor OMEMO 0.3 devicelist (twomemo: {twomemo_err}; oldmemo: {oldmemo_err})"
    ))
}

#[allow(clippy::too_many_arguments)]
async fn handle_command_inner(
    own_jid: &BareJid,
    client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
    rooms: &mut HashMap<BareJid, MucRoom>,
    occupants_cache: &mut HashMap<(BareJid, omemo_pep::Backend), Vec<(BareJid, Vec<u32>)>>,
    spec_locks: &InboundSpecLocks,
    cmd: Command,
    replay_rowid: Option<i64>,
    metrics: &DaemonMetrics,
) -> Result<()> {
    match cmd {
        Command::Send {
            peer,
            device,
            backend,
            body,
            id,
        } => {
            let peer_jid_for_probe = BareJid::from_str_strict(&peer)?;
            // `Auto` defers backend choice to here: we consult the
            // peer's `InboundSpecLocks` entry from the last inbound,
            // then fall back to probing PEP devicelists in priority
            // order (Westron/OMEMO 2 before OMEMO 0.3). This is what
            // keeps an iOS Monal peer (OMEMO 0.3 only) reachable
            // without callers having to know the peer's spec.
            let backend = if backend == BackendArg::Auto {
                resolve_auto_backend(&peer_jid_for_probe, spec_locks, client).await?
            } else {
                backend
            };
            tracing::info!(peer = %peer, ?device, ?backend, body_len = body.len(), "send");
            // Persist this command in the outbox before encrypting,
            // so a daemon SIGKILL in the middle of fan-out doesn't
            // silently lose the message. The row is dropped only
            // after `sent` has been emitted for the whole fan-out.
            // (Replay on next startup; see `replay_outbox`.)
            // Replay path skips enqueue — the original row is
            // still in the store and we'll dequeue *that* one.
            let outbox_rowid = match replay_rowid {
                Some(existing) => Some(existing),
                None => enqueue_send_outbox(store, &peer, device, backend, &body, id.as_deref()),
            };
            let peer_jid = BareJid::from_str_strict(&peer)?;
            let backend_label = match backend {
                BackendArg::Twomemo => "twomemo",
                BackendArg::Oldmemo => "oldmemo",
                BackendArg::Auto => unreachable!("Auto resolved at Send entry"),
            };
            // Two paths, gated by `device`:
            //
            //   Some(d) — caller pinned a specific device id (e.g.
            //     orchestrator targeting one of its own resources for
            //     backward-compat). Use the single-recipient
            //     `send_one` path: ONE `<encrypted>` with ONE
            //     `<key rid=d>`. Implicit-bootstrap via fetch_bundle
            //     happens inside `send_one` if no session yet.
            //
            //   None    — XEP-0384 §4.6 multi-device fan-out. The
            //     authoritative recipient set is the peer's currently-
            //     advertised PEP devicelist; sessions for devices the
            //     peer no longer advertises are IGNORED (they're stale
            //     from device churn). For each advertised device we
            //     load the existing session or bootstrap a fresh one
            //     from the peer's bundle. Then we call the
            //     multi-recipient encrypt helper (`encrypt_to_peers`
            //     / `encrypt_to_peers_oldmemo`) to seal ONE payload
            //     with N `<key rid=...>` entries — exactly one wire
            //     stanza, dispatched once. ejabberd carbons that single
            //     stanza to every live resource; each device finds its
            //     own `<key>` and decrypts. No garbage "encrypted for
            //     another device" carbons.
            let mut any_success = false;
            let attempted_devices: Vec<u32>;
            match device {
                Some(d) => {
                    attempted_devices = vec![d];
                    match send_one(client, store, own_device_id, &peer_jid, d, backend, &body).await
                    {
                        Ok(()) => {
                            any_success = true;
                            emit(&Event::Sent {
                                peer: peer.clone(),
                                device: d,
                                backend,
                                id: id.clone(),
                            })
                            .await?;
                            metrics
                                .sent_total
                                .get_or_create(&BackendLabel {
                                    backend: backend_label,
                                })
                                .inc();
                        }
                        Err(e) => {
                            tracing::warn!(
                                peer = %peer,
                                device = d,
                                error = %e,
                                "pinned-device send failed"
                            );
                            let _ = emit(&Event::Error {
                                kind: "send".into(),
                                detail: format!("send to {peer}/{d}: {e:#}"),
                                id: id.clone(),
                            })
                            .await;
                        }
                    }
                }
                None => {
                    // PEP devicelist is the authoritative recipient
                    // set per XEP-0384 §4.6. Reject the send entirely
                    // if the peer publishes no devicelist — there's
                    // nothing to send to.
                    let advertised: Vec<u32> = match backend {
                        BackendArg::Twomemo => fetch_device_list(client, Some(peer_jid.clone()))
                            .await
                            .map_err(|e| {
                                anyhow!("fetch_device_list (twomemo) for {peer_jid}: {e}")
                            })?
                            .devices
                            .into_iter()
                            .map(|d| d.id)
                            .collect(),
                        BackendArg::Oldmemo => {
                            fetch_old_device_list(client, Some(peer_jid.clone()))
                                .await
                                .map_err(|e| anyhow!("fetch_old_device_list for {peer_jid}: {e}"))?
                                .devices
                        }
                        BackendArg::Auto => unreachable!("Auto resolved at Send entry"),
                    };
                    let mut set: std::collections::BTreeSet<u32> = advertised.into_iter().collect();
                    set.remove(&own_device_id);
                    if set.is_empty() {
                        return Err(anyhow!(
                            "peer {peer} advertises no devices in `{:?}` namespace",
                            backend
                        ));
                    }
                    let target_devices: Vec<u32> = set.into_iter().collect();
                    attempted_devices = target_devices.clone();

                    // For each advertised device: load existing
                    // session OR bootstrap a fresh one from the
                    // peer's bundle. Bootstrap failures (missing
                    // bundle, exhausted OPKs, etc.) drop that one
                    // device from the fan-out but DO NOT abort —
                    // the remaining devices still get the message.
                    match backend {
                        BackendArg::Twomemo => {
                            struct PreSpec {
                                device: u32,
                                kex: Option<omemo_pep::KexCarrier>,
                            }
                            let mut prespecs: Vec<PreSpec> = Vec::new();
                            for &d in &target_devices {
                                let has_session = store
                                    .load_session_snapshot(peer_jid.as_str(), d)
                                    .map_err(|e| anyhow!("load_session: {e}"))?
                                    .is_some();
                                if has_session {
                                    prespecs.push(PreSpec {
                                        device: d,
                                        kex: None,
                                    });
                                    continue;
                                }
                                match bootstrap_session(
                                    client,
                                    store,
                                    &peer_jid,
                                    d,
                                    BackendArg::Twomemo,
                                )
                                .await
                                {
                                    Ok(FreshKex::Twomemo(k)) => {
                                        prespecs.push(PreSpec {
                                            device: d,
                                            kex: Some(k),
                                        });
                                    }
                                    Ok(FreshKex::Oldmemo(_)) => unreachable!("backend mismatch"),
                                    Err(e) => {
                                        tracing::warn!(
                                            peer = %peer_jid,
                                            device = d,
                                            error = %e,
                                            "fan-out: bootstrap failed for one device; skipping"
                                        );
                                        let _ = emit(&Event::Error {
                                            kind: "send".into(),
                                            detail: format!("bootstrap {peer}/{d}: {e:#}"),
                                            id: id.clone(),
                                        })
                                        .await;
                                    }
                                }
                            }
                            if prespecs.is_empty() {
                                tracing::warn!(
                                    peer = %peer,
                                    "fan-out: no usable recipient devices after bootstrap; \
                                     leaving outbox for replay"
                                );
                            } else {
                                let peer_jid_str = peer_jid.as_str().to_owned();
                                let specs: Vec<(
                                    PeerSpec<'_>,
                                    Box<dyn omemo_doubleratchet::dh_ratchet::DhPrivProvider>,
                                )> = prespecs
                                    .iter()
                                    .map(|p| {
                                        (
                                            PeerSpec {
                                                jid: peer_jid_str.as_str(),
                                                device_id: p.device,
                                                kex: p.kex.clone(),
                                            },
                                            random_priv_provider(16),
                                        )
                                    })
                                    .collect();
                                match encrypt_to_peers(
                                    store,
                                    own_device_id,
                                    peer_jid.as_str(),
                                    &body,
                                    specs,
                                ) {
                                    Ok(encrypted) => {
                                        let send_res = match caps_for_self(store, own_device_id) {
                                            Ok(caps) => send_encrypted_with_caps(
                                                client,
                                                peer_jid.clone(),
                                                &encrypted,
                                                &caps,
                                            )
                                            .await
                                            .map_err(|e| anyhow!("send_encrypted_with_caps: {e}")),
                                            Err(_) => {
                                                send_encrypted(client, peer_jid.clone(), &encrypted)
                                                    .await
                                                    .map_err(|e| anyhow!("send_encrypted: {e}"))
                                            }
                                        };
                                        match send_res {
                                            Ok(()) => {
                                                any_success = true;
                                                for p in &prespecs {
                                                    emit(&Event::Sent {
                                                        peer: peer.clone(),
                                                        device: p.device,
                                                        backend,
                                                        id: id.clone(),
                                                    })
                                                    .await?;
                                                    metrics
                                                        .sent_total
                                                        .get_or_create(&BackendLabel {
                                                            backend: backend_label,
                                                        })
                                                        .inc();
                                                }
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    peer = %peer,
                                                    error = %e,
                                                    "fan-out: stanza send failed"
                                                );
                                                let _ = emit(&Event::Error {
                                                    kind: "send".into(),
                                                    detail: format!("send to {peer}: {e:#}"),
                                                    id: id.clone(),
                                                })
                                                .await;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            peer = %peer,
                                            error = %e,
                                            "fan-out: encrypt_to_peers failed"
                                        );
                                        let _ = emit(&Event::Error {
                                            kind: "send".into(),
                                            detail: format!("encrypt_to_peers {peer}: {e:#}"),
                                            id: id.clone(),
                                        })
                                        .await;
                                    }
                                }
                            }
                        }
                        BackendArg::Oldmemo => {
                            struct PreSpecOld {
                                device: u32,
                                kex: Option<omemo_pep::KexCarrierOld>,
                            }
                            let mut prespecs: Vec<PreSpecOld> = Vec::new();
                            for &d in &target_devices {
                                let has_session = store
                                    .load_oldmemo_session_snapshot(peer_jid.as_str(), d)
                                    .map_err(|e| anyhow!("load_oldmemo_session: {e}"))?
                                    .is_some();
                                if has_session {
                                    prespecs.push(PreSpecOld {
                                        device: d,
                                        kex: None,
                                    });
                                    continue;
                                }
                                match bootstrap_session(
                                    client,
                                    store,
                                    &peer_jid,
                                    d,
                                    BackendArg::Oldmemo,
                                )
                                .await
                                {
                                    Ok(FreshKex::Oldmemo(k)) => {
                                        prespecs.push(PreSpecOld {
                                            device: d,
                                            kex: Some(k),
                                        });
                                    }
                                    Ok(FreshKex::Twomemo(_)) => unreachable!("backend mismatch"),
                                    Err(e) => {
                                        tracing::warn!(
                                            peer = %peer_jid,
                                            device = d,
                                            error = %e,
                                            "fan-out (oldmemo): bootstrap failed for one device; skipping"
                                        );
                                        let _ = emit(&Event::Error {
                                            kind: "send".into(),
                                            detail: format!("bootstrap_oldmemo {peer}/{d}: {e:#}"),
                                            id: id.clone(),
                                        })
                                        .await;
                                    }
                                }
                            }
                            if prespecs.is_empty() {
                                tracing::warn!(
                                    peer = %peer,
                                    "fan-out (oldmemo): no usable recipient devices after bootstrap"
                                );
                            } else {
                                let peer_jid_str = peer_jid.as_str().to_owned();
                                let specs: Vec<(
                                    omemo_pep::PeerSpecOld<'_>,
                                    Box<dyn omemo_doubleratchet::dh_ratchet::DhPrivProvider>,
                                )> = prespecs
                                    .iter()
                                    .map(|p| {
                                        (
                                            omemo_pep::PeerSpecOld {
                                                jid: peer_jid_str.as_str(),
                                                device_id: p.device,
                                                kex: p.kex.clone(),
                                            },
                                            random_priv_provider(16),
                                        )
                                    })
                                    .collect();
                                match omemo_pep::encrypt_to_peers_oldmemo(
                                    store,
                                    own_device_id,
                                    &body,
                                    specs,
                                ) {
                                    Ok(encrypted) => {
                                        let send_res = match caps_for_self(store, own_device_id) {
                                            Ok(caps) => send_encrypted_old_with_caps(
                                                client,
                                                peer_jid.clone(),
                                                &encrypted,
                                                &caps,
                                            )
                                            .await
                                            .map_err(|e| {
                                                anyhow!("send_encrypted_old_with_caps: {e}")
                                            }),
                                            Err(_) => send_encrypted_old(
                                                client,
                                                peer_jid.clone(),
                                                &encrypted,
                                            )
                                            .await
                                            .map_err(|e| anyhow!("send_encrypted_old: {e}")),
                                        };
                                        match send_res {
                                            Ok(()) => {
                                                any_success = true;
                                                for p in &prespecs {
                                                    emit(&Event::Sent {
                                                        peer: peer.clone(),
                                                        device: p.device,
                                                        backend,
                                                        id: id.clone(),
                                                    })
                                                    .await?;
                                                    metrics
                                                        .sent_total
                                                        .get_or_create(&BackendLabel {
                                                            backend: backend_label,
                                                        })
                                                        .inc();
                                                }
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    peer = %peer,
                                                    error = %e,
                                                    "fan-out (oldmemo): stanza send failed"
                                                );
                                                let _ = emit(&Event::Error {
                                                    kind: "send".into(),
                                                    detail: format!("send_old to {peer}: {e:#}"),
                                                    id: id.clone(),
                                                })
                                                .await;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            peer = %peer,
                                            error = %e,
                                            "fan-out: encrypt_to_peers_oldmemo failed"
                                        );
                                        let _ = emit(&Event::Error {
                                            kind: "send".into(),
                                            detail: format!(
                                                "encrypt_to_peers_oldmemo {peer}: {e:#}"
                                            ),
                                            id: id.clone(),
                                        })
                                        .await;
                                    }
                                }
                            }
                        }
                        BackendArg::Auto => unreachable!("Auto resolved at Send entry"),
                    }
                }
            }
            // At least one device got the message → drop the
            // outbox row. If every device failed, leave the row
            // for replay on next startup (peer might be offline
            // or briefly unreachable).
            if any_success {
                if let Some(rowid) = outbox_rowid {
                    let _ = store.dequeue_outbox(rowid);
                }
            } else {
                tracing::warn!(
                    peer = %peer,
                    targets = ?attempted_devices,
                    "fan-out: every device failed; leaving outbox row for replay"
                );
            }
        }
        Command::Discover { peer, backend, id } => {
            let peer_jid = BareJid::from_str_strict(&peer)?;
            // `Auto` on Discover resolves the same way as on Send.
            let backend = if backend == BackendArg::Auto {
                resolve_auto_backend(&peer_jid, spec_locks, client).await?
            } else {
                backend
            };
            let devices = match backend {
                BackendArg::Twomemo => fetch_device_list(client, Some(peer_jid))
                    .await
                    .map_err(|e| anyhow!("fetch_device_list: {e}"))?
                    .devices
                    .into_iter()
                    .map(|d| d.id)
                    .collect(),
                BackendArg::Oldmemo => {
                    fetch_old_device_list(client, Some(peer_jid))
                        .await
                        .map_err(|e| anyhow!("fetch_old_device_list: {e}"))?
                        .devices
                }
                BackendArg::Auto => unreachable!("Auto resolved above"),
            };
            emit(&Event::DeviceList {
                peer,
                backend,
                devices,
                id,
            })
            .await?;
        }
        Command::JoinMuc { room, nick, id } => {
            // MVP architecture decision: `join_muc` only sends the
            // presence. It does NOT block to fetch occupant
            // devicelists — the daemon's command handler runs
            // inside `tokio::select!`, so any code that awaits
            // here (sleep, IQ fetch, etc.) prevents the inbound
            // arm from dispatching the presence stanzas the
            // server is sending us right now. Without those
            // dispatches the room state stays empty and the
            // refresh sees nobody.
            //
            // Instead, the daemon emits `muc_joined` immediately
            // with an empty occupant list, then streams
            // `muc_occupant_joined` events as presences arrive.
            // The orchestrator decides when the room is "settled"
            // (typical: after seeing every expected nick or after
            // a small idle period) and issues `refresh_muc` to
            // snapshot the OMEMO devicelists in one shot. Splitting
            // these phases keeps the daemon cooperative.
            let room_jid = BareJid::from_str_strict(&room)?;
            let muc = MucRoom::new(room_jid.clone(), nick.clone());
            muc.send_join(client)
                .await
                .map_err(|e| anyhow!("send_join: {e}"))?;
            rooms.insert(room_jid.clone(), muc);
            // Two cache slots per room — one per backend. Filled
            // by `RefreshMuc`. Empty entries are inert; SendMuc
            // refuses if the slot for its backend is empty.
            occupants_cache.insert((room_jid.clone(), omemo_pep::Backend::Twomemo), Vec::new());
            occupants_cache.insert((room_jid, omemo_pep::Backend::Oldmemo), Vec::new());
            emit(&Event::MucJoined {
                room,
                occupants: Vec::new(),
                id,
            })
            .await?;
        }
        Command::SendMuc {
            room,
            body,
            backend,
            id,
        } => {
            let room_jid = BareJid::from_str_strict(&room)?;
            let muc = rooms
                .get(&room_jid)
                .ok_or_else(|| anyhow!("not in MUC {room} (run join_muc first)"))?;
            // MUC doesn't carry per-occupant spec locks today (that's
            // the v3 follow-up). When given `Auto`, fall back to
            // OMEMO 2 — callers that need OMEMO 0.3 fan-out in a MUC
            // must request it explicitly.
            let backend = if backend == BackendArg::Auto {
                BackendArg::Twomemo
            } else {
                backend
            };
            let pep_backend = match backend {
                BackendArg::Twomemo => omemo_pep::Backend::Twomemo,
                BackendArg::Oldmemo => omemo_pep::Backend::Oldmemo,
                BackendArg::Auto => unreachable!("Auto folded above"),
            };
            let occupant_devs = occupants_cache
                .get(&(room_jid.clone(), pep_backend))
                .ok_or_else(|| anyhow!("no {backend:?} devicelist cache for {room} (run refresh_muc with backend={backend:?})"))?
                .clone();
            if occupant_devs.iter().all(|(_, devs)| devs.is_empty()) {
                return Err(anyhow!(
                    "send_muc: no occupant devicelists cached for {room}/{backend:?} — \
                     issue `refresh_muc` (with `backend` matching) after seeing `muc_occupant_joined`"
                ));
            }

            #[allow(clippy::single_match_else)]
            match backend {
                BackendArg::Auto => unreachable!("Auto folded above"),
                BackendArg::Twomemo => {
                    struct PreSpec {
                        peer_jid: String,
                        device: u32,
                        kex: Option<omemo_pep::KexCarrier>,
                    }
                    let mut prespecs: Vec<PreSpec> = Vec::new();
                    for (peer_jid, device_ids) in &occupant_devs {
                        for &device in device_ids {
                            let kex = if store
                                .load_session_snapshot(peer_jid.as_str(), device)
                                .map_err(|e| anyhow!("load_session: {e}"))?
                                .is_none()
                            {
                                let mut ephemeral_priv = [0u8; 32];
                                OsRng.fill_bytes(&mut ephemeral_priv);
                                let bundle = fetch_bundle(client, Some(peer_jid.clone()), device)
                                    .await
                                    .map_err(|e| {
                                        anyhow!("fetch_bundle({peer_jid}/{device}): {e}")
                                    })?;
                                let opk_id = bundle
                                    .prekeys
                                    .first()
                                    .ok_or_else(|| {
                                        anyhow!("peer {peer_jid}/{device} bundle has no OPKs")
                                    })?
                                    .id;
                                Some(bootstrap_and_save_active(
                                    store,
                                    peer_jid.as_str(),
                                    device,
                                    &bundle,
                                    opk_id,
                                    ephemeral_priv,
                                    random_priv_provider(32),
                                )?)
                            } else {
                                None
                            };
                            prespecs.push(PreSpec {
                                peer_jid: peer_jid.as_str().to_owned(),
                                device,
                                kex,
                            });
                        }
                    }
                    let specs: Vec<(
                        PeerSpec<'_>,
                        Box<dyn omemo_doubleratchet::dh_ratchet::DhPrivProvider>,
                    )> = prespecs
                        .iter()
                        .map(|p| {
                            (
                                PeerSpec {
                                    jid: p.peer_jid.as_str(),
                                    device_id: p.device,
                                    kex: p.kex.clone(),
                                },
                                random_priv_provider(16),
                            )
                        })
                        .collect();
                    let encrypted =
                        encrypt_to_peers(store, own_device_id, room_jid.as_str(), &body, specs)
                            .map_err(|e| anyhow!("encrypt_to_peers: {e}"))?;
                    muc.send_groupchat(client, &encrypted)
                        .await
                        .map_err(|e| anyhow!("send_groupchat: {e}"))?;
                }
                BackendArg::Oldmemo => {
                    // OMEMO 0.3 fan-out — Converse.js compat path
                    // (P3-5). Same per-device bootstrap pattern as
                    // twomemo, but using `bootstrap_and_save_active_oldmemo`
                    // + `encrypt_to_peers_oldmemo` and the OMEMO 0.3
                    // wire encoder (raw AEAD body, no SCE envelope).
                    struct PreSpecOld {
                        peer_jid: String,
                        device: u32,
                        kex: Option<omemo_pep::KexCarrierOld>,
                    }
                    let mut prespecs: Vec<PreSpecOld> = Vec::new();
                    for (peer_jid, device_ids) in &occupant_devs {
                        for &device in device_ids {
                            let kex = if store
                                .load_oldmemo_session_snapshot(peer_jid.as_str(), device)
                                .map_err(|e| anyhow!("load_oldmemo_session: {e}"))?
                                .is_none()
                            {
                                let mut ephemeral_priv = [0u8; 32];
                                OsRng.fill_bytes(&mut ephemeral_priv);
                                let bundle =
                                    fetch_old_bundle(client, Some(peer_jid.clone()), device)
                                        .await
                                        .map_err(|e| {
                                            anyhow!("fetch_old_bundle({peer_jid}/{device}): {e}")
                                        })?;
                                let opk_id = bundle
                                    .prekeys
                                    .first()
                                    .ok_or_else(|| {
                                        anyhow!(
                                            "peer {peer_jid}/{device} oldmemo bundle has no OPKs"
                                        )
                                    })?
                                    .id;
                                Some(bootstrap_and_save_active_oldmemo(
                                    store,
                                    peer_jid.as_str(),
                                    device,
                                    &bundle,
                                    opk_id,
                                    ephemeral_priv,
                                    random_priv_provider(32),
                                )?)
                            } else {
                                None
                            };
                            prespecs.push(PreSpecOld {
                                peer_jid: peer_jid.as_str().to_owned(),
                                device,
                                kex,
                            });
                        }
                    }
                    let specs: Vec<(
                        omemo_pep::PeerSpecOld<'_>,
                        Box<dyn omemo_doubleratchet::dh_ratchet::DhPrivProvider>,
                    )> = prespecs
                        .iter()
                        .map(|p| {
                            (
                                omemo_pep::PeerSpecOld {
                                    jid: p.peer_jid.as_str(),
                                    device_id: p.device,
                                    kex: p.kex.clone(),
                                },
                                random_priv_provider(16),
                            )
                        })
                        .collect();
                    let encrypted =
                        omemo_pep::encrypt_to_peers_oldmemo(store, own_device_id, &body, specs)
                            .map_err(|e| anyhow!("encrypt_to_peers_oldmemo: {e}"))?;
                    // Wrap into a groupchat <message>. There's no
                    // dedicated `send_old_groupchat` on MucRoom yet —
                    // we send via the underlying tokio_xmpp client
                    // with type=groupchat to the room's bare JID.
                    let xml = encrypted
                        .encode()
                        .map_err(|e| anyhow!("encode old encrypted: {e}"))?;
                    let elem =
                        <xmpp_parsers::minidom::Element as std::str::FromStr>::from_str(&xml)
                            .map_err(|e| anyhow!("parse old encrypted: {e}"))?;
                    let msg = xmpp_parsers::message::Message::groupchat(Some(
                        xmpp_parsers::jid::Jid::from(room_jid.clone()),
                    ))
                    .with_payloads(vec![elem]);
                    client
                        .send_stanza(msg.into())
                        .await
                        .map_err(|e| anyhow!("send groupchat (oldmemo): {e}"))?;
                }
            }
            emit(&Event::Sent {
                peer: room.clone(),
                device: 0,
                backend,
                id,
            })
            .await?;
            metrics
                .sent_total
                .get_or_create(&BackendLabel {
                    backend: match backend {
                        BackendArg::Twomemo => "twomemo",
                        BackendArg::Oldmemo => "oldmemo",
                        BackendArg::Auto => unreachable!("Auto folded above"),
                    },
                })
                .inc();
            let _ = room;
        }
        Command::RefreshMuc { room, backend, id } => {
            let room_jid = BareJid::from_str_strict(&room)?;
            let muc = rooms
                .get(&room_jid)
                .ok_or_else(|| anyhow!("not in MUC {room}"))?;
            let backend = if backend == BackendArg::Auto {
                BackendArg::Twomemo
            } else {
                backend
            };
            let pep_backend = match backend {
                BackendArg::Twomemo => omemo_pep::Backend::Twomemo,
                BackendArg::Oldmemo => omemo_pep::Backend::Oldmemo,
                BackendArg::Auto => unreachable!("Auto folded above"),
            };
            let occupant_devs = match backend {
                BackendArg::Twomemo => muc
                    .refresh_device_lists(client, store)
                    .await
                    .map_err(|e| anyhow!("refresh_device_lists: {e}"))?,
                BackendArg::Oldmemo => muc
                    .refresh_old_device_lists(client, store)
                    .await
                    .map_err(|e| anyhow!("refresh_old_device_lists: {e}"))?,
                BackendArg::Auto => unreachable!("Auto folded above"),
            };
            let infos = occupant_infos(muc, &occupant_devs);
            occupants_cache.insert((room_jid, pep_backend), occupant_devs);
            emit(&Event::MucRefreshed {
                room,
                occupants: infos,
                id,
            })
            .await?;
        }
        Command::LeaveMuc { room, id } => {
            let room_jid = BareJid::from_str_strict(&room)?;
            if let Some(muc) = rooms.remove(&room_jid) {
                let _ = muc.send_leave(client).await;
            }
            occupants_cache.remove(&(room_jid.clone(), omemo_pep::Backend::Twomemo));
            occupants_cache.remove(&(room_jid, omemo_pep::Backend::Oldmemo));
            emit(&Event::MucLeft { room, id }).await?;
        }
        Command::Status { id } => {
            let twomemo_sessions = store
                .session_count(omemo_pep::Backend::Twomemo)
                .map_err(|e| anyhow!("session_count(twomemo): {e}"))?;
            let oldmemo_sessions = store
                .session_count(omemo_pep::Backend::Oldmemo)
                .map_err(|e| anyhow!("session_count(oldmemo): {e}"))?;
            let opk_pool_size = store
                .count_unconsumed_opks()
                .map_err(|e| anyhow!("count_unconsumed_opks: {e}"))?;
            let uptime_secs = STARTED_AT.get().map(|t| t.elapsed().as_secs()).unwrap_or(0);
            emit(&Event::Status {
                jid: own_jid.to_string(),
                device_id: own_device_id,
                twomemo_sessions,
                oldmemo_sessions,
                opk_pool_size,
                joined_muc_count: rooms.len(),
                uptime_secs,
                connection_state: connection_state_str(),
                id,
            })
            .await?;
        }
        Command::SetTrust {
            peer,
            device,
            state,
            id,
        } => {
            let updated = store
                .set_trust(&peer, device, state.as_state())
                .map_err(|e| anyhow!("set_trust: {e}"))?;
            if !updated {
                return Err(anyhow!("set_trust: no recorded device for {peer}/{device}"));
            }
            emit(&Event::TrustSet {
                peer,
                device,
                state,
                id,
            })
            .await?;
        }
        Command::ForceRetrust {
            peer,
            device,
            new_ik_hex,
            state,
            id,
        } => {
            let new_ik = parse_hex32(&new_ik_hex)
                .ok_or_else(|| anyhow!("force_retrust: new_ik_hex must be 64 hex chars"))?;
            store
                .force_set_ik(&peer, device, &new_ik, state.as_state())
                .map_err(|e| anyhow!("force_set_ik: {e}"))?;
            emit(&Event::Retrusted { peer, device, id }).await?;
        }
        Command::ListPending { id } => {
            let entries = store
                .pending_devices()
                .map_err(|e| anyhow!("pending_devices: {e}"))?
                .into_iter()
                .map(|d| PendingTrustEntry {
                    peer: d.bare_jid,
                    device: d.device_id,
                    ik_fingerprint: hex_encode(&d.ik_pub),
                    first_seen_at: d.first_seen_at,
                })
                .collect();
            emit(&Event::PendingTrusts { entries, id }).await?;
        }
        Command::Shutdown => unreachable!("shutdown is handled at main_loop top-level"),
    }
    Ok(())
}

/// Lowercase-hex encode a 32-byte buffer (64 chars). Fingerprint
/// representation in the daemon protocol.
fn hex_encode(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Parse a 64-char lowercase-hex string back into a 32-byte
/// buffer. Returns `None` on length / non-hex char errors.
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// MUC helpers
// ---------------------------------------------------------------------------

/// Resolve `(real_jid, devices)` pairs back to the room's
/// `(real_jid, nick, devices)` triples for the wire event shape.
fn occupant_infos(muc: &MucRoom, devs: &[(BareJid, Vec<u32>)]) -> Vec<MucOccupantInfo> {
    let mut out = Vec::with_capacity(devs.len());
    for (jid, devices) in devs {
        // Find the in-room nick for this real_jid (best-effort).
        let nick = muc
            .occupants
            .values()
            .find(|o| o.real_jid.as_ref() == Some(jid))
            .map(|o| o.nick.clone())
            .unwrap_or_default();
        out.push(MucOccupantInfo {
            real_jid: jid.to_string(),
            nick,
            devices: devices.clone(),
        });
    }
    out
}

async fn handle_presence(
    rooms: &mut HashMap<BareJid, MucRoom>,
    presence: &xmpp_parsers::presence::Presence,
) {
    use omemo_pep::MucEvent;
    let Some(from) = presence.from.as_ref() else {
        return;
    };
    let from_bare = from.to_bare();
    let Some(muc) = rooms.get_mut(&from_bare) else {
        return;
    };
    let event = match muc.handle_presence(presence) {
        Ok(e) => e,
        Err(_) => return,
    };
    match event {
        MucEvent::OccupantJoined { occupant } => {
            let _ = emit(&Event::MucOccupantJoined {
                room: from_bare.to_string(),
                nick: occupant.nick.clone(),
                real_jid: occupant.real_jid.as_ref().map(|j| j.to_string()),
            })
            .await;
        }
        MucEvent::OccupantLeft { nick } => {
            let _ = emit(&Event::MucOccupantLeft {
                room: from_bare.to_string(),
                nick,
            })
            .await;
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
async fn handle_inbound_muc(
    own_jid: &BareJid,
    _client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
    rooms: &HashMap<BareJid, MucRoom>,
    msg: &xmpp_parsers::message::Message,
    sender_opt: Option<&BareJid>,
    encrypted_any: EncryptedAny,
    trust_policy: TrustPolicy,
    metrics: &DaemonMetrics,
) -> Result<()> {
    let from_full = msg
        .from
        .as_ref()
        .and_then(|j| j.try_as_full().ok().cloned())
        .ok_or_else(|| anyhow!("groupchat <message> has no full from-JID"))?;
    let _ = sender_opt; // sender_opt is bare-of-room; we want the occupant's real bare below
    let room_bare = from_full.to_bare();
    let muc = rooms
        .get(&room_bare)
        .ok_or_else(|| anyhow!("groupchat from unknown room: {room_bare}"))?;
    let real_bare = muc
        .resolve_sender_real_jid(&from_full)
        .ok_or_else(|| anyhow!("can't resolve real JID for {from_full}"))?
        .clone();
    let nick = from_full.resource().to_string();

    // Skip our own MUC echo: alice sends to room → ejabberd reflects
    // back to alice. Alice's device id isn't in `<keys>` (we don't
    // encrypt to ourselves) so `inbound_kind` would error. Drop it.
    if &real_bare == own_jid {
        return Ok(());
    }

    match encrypted_any {
        EncryptedAny::Twomemo(encrypted) => {
            let sender_device = encrypted.sid;
            let kind = inbound_kind(&encrypted, own_jid.as_str(), own_device_id)
                .context("classify groupchat inbound (twomemo)")?;
            let was_kex = matches!(kind, InboundKind::Kex);
            let recovered = match kind {
                InboundKind::Kex => receive_first_message(
                    store,
                    &encrypted,
                    own_jid.as_str(),
                    own_device_id,
                    room_bare.as_str(),
                    real_bare.as_str(),
                    sender_device,
                    trust_policy,
                    random_priv_provider(16),
                )?,
                InboundKind::Follow => receive_followup(
                    store,
                    &encrypted,
                    own_jid.as_str(),
                    own_device_id,
                    room_bare.as_str(),
                    real_bare.as_str(),
                    sender_device,
                    random_priv_provider(16),
                )?,
            };
            let _ = replenish_opks(store, REPLENISH_TARGET, &mut OsRng);
            emit(&Event::MucMessage {
                room: room_bare.to_string(),
                from_real_jid: real_bare.to_string(),
                from_nick: nick,
                device: sender_device,
                backend: BackendArg::Twomemo,
                body: recovered.body,
            })
            .await?;
            metrics
                .received_total
                .get_or_create(&BackendLabel { backend: "twomemo" })
                .inc();
            if was_kex {
                emit_pending_trust_if_needed(store, &real_bare, sender_device, metrics).await;
            }
        }
        EncryptedAny::Oldmemo(encrypted) => {
            // OMEMO 0.3 MUC inbound (P3-5). Same flow as 1:1 but
            // `envelope_to` is the room's bare JID (we ignore it
            // for oldmemo since there's no SCE envelope wrapper).
            let sender_device = encrypted.sid;
            let kind = inbound_kind_oldmemo(&encrypted, own_device_id)
                .context("classify groupchat inbound (oldmemo)")?;
            let was_kex = matches!(kind, InboundOldKind::Kex);
            let body_bytes = match kind {
                InboundOldKind::Kex => {
                    let bundle = fetch_old_bundle(_client, Some(real_bare.clone()), sender_device)
                        .await
                        .context("fetch sender oldmemo bundle for IK")?;
                    receive_first_message_oldmemo(
                        store,
                        &encrypted,
                        own_device_id,
                        real_bare.as_str(),
                        sender_device,
                        bundle.identity_key_ed,
                        trust_policy,
                        random_priv_provider(16),
                    )?
                }
                InboundOldKind::Follow => receive_followup_oldmemo(
                    store,
                    &encrypted,
                    own_device_id,
                    real_bare.as_str(),
                    sender_device,
                    random_priv_provider(16),
                )?,
            };
            let _ = replenish_opks(store, REPLENISH_TARGET, &mut OsRng);
            let body = String::from_utf8(body_bytes)
                .map_err(|e| anyhow!("oldmemo body not UTF-8: {e}"))?;
            emit(&Event::MucMessage {
                room: room_bare.to_string(),
                from_real_jid: real_bare.to_string(),
                from_nick: nick,
                device: sender_device,
                backend: BackendArg::Oldmemo,
                body,
            })
            .await?;
            metrics
                .received_total
                .get_or_create(&BackendLabel { backend: "oldmemo" })
                .inc();
            if was_kex {
                emit_pending_trust_if_needed(store, &real_bare, sender_device, metrics).await;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Listen for SIGTERM and SIGINT and synthesise a `Shutdown`
/// command on the same channel stdin uses. The main loop already
/// knows how to handle `Shutdown` cleanly (drain pending events,
/// send `</stream:stream>`, emit `goodbye`, exit 0); reusing it
/// keeps shutdown semantics consistent regardless of trigger.
#[cfg(unix)]
async fn signal_listener(tx: mpsc::Sender<Command>) {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(_) => return,
    };
    let signal_name = tokio::select! {
        _ = sigterm.recv() => "SIGTERM",
        _ = sigint.recv()  => "SIGINT",
    };
    tracing::info!(signal = signal_name, "shutdown signal received");
    let _ = tx.send(Command::Shutdown).await;
}

/// Read JSON Lines from stdin into the command channel. Stdin EOF
/// closes the channel so the main loop exits cleanly.
async fn stdin_reader(tx: mpsc::Sender<Command>) {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Command>(line) {
                    Ok(cmd) => {
                        if tx.send(cmd).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = emit(&Event::Error {
                            kind: "parse".into(),
                            detail: format!("bad command line: {e}"),
                            id: None,
                        })
                        .await;
                    }
                }
            }
            Ok(None) => return, // EOF
            Err(e) => {
                let _ = emit(&Event::Error {
                    kind: "stdin".into(),
                    detail: e.to_string(),
                    id: None,
                })
                .await;
                return;
            }
        }
    }
}

/// Serialise + write one event to stdout. Each event is exactly
/// one line (LF-terminated) so the consumer can use line-based
/// parsing.
async fn emit(event: &Event) -> Result<()> {
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    let mut stdout = tokio::io::stdout();
    stdout.write_all(line.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

enum FreshKex {
    Twomemo(omemo_pep::KexCarrier),
    Oldmemo(omemo_pep::KexCarrierOld),
}

async fn bootstrap_session(
    client: &mut Client,
    store: &mut Store,
    peer_jid: &BareJid,
    device: u32,
    backend: BackendArg,
) -> Result<FreshKex> {
    let mut ephemeral_priv = [0u8; 32];
    OsRng.fill_bytes(&mut ephemeral_priv);
    match backend {
        BackendArg::Auto => unreachable!("Auto must be resolved before bootstrap"),
        BackendArg::Twomemo => {
            let bundle = fetch_bundle(client, Some(peer_jid.clone()), device)
                .await
                .map_err(|e| anyhow!("fetch_bundle: {e}"))?;
            let chosen_opk_id = bundle
                .prekeys
                .first()
                .ok_or_else(|| anyhow!("peer twomemo bundle has no OPKs left"))?
                .id;
            let kex = bootstrap_and_save_active(
                store,
                peer_jid.as_str(),
                device,
                &bundle,
                chosen_opk_id,
                ephemeral_priv,
                random_priv_provider(32),
            )?;
            Ok(FreshKex::Twomemo(kex))
        }
        BackendArg::Oldmemo => {
            let bundle = fetch_old_bundle(client, Some(peer_jid.clone()), device)
                .await
                .map_err(|e| anyhow!("fetch_old_bundle: {e}"))?;
            let chosen_opk_id = bundle
                .prekeys
                .first()
                .ok_or_else(|| anyhow!("peer oldmemo bundle has no OPKs left"))?
                .id;
            let kex = bootstrap_and_save_active_oldmemo(
                store,
                peer_jid.as_str(),
                device,
                &bundle,
                chosen_opk_id,
                ephemeral_priv,
                random_priv_provider(32),
            )?;
            Ok(FreshKex::Oldmemo(kex))
        }
    }
}

async fn send_one(
    client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
    peer_jid: &BareJid,
    device: u32,
    backend: BackendArg,
    body: &str,
) -> Result<()> {
    match backend {
        BackendArg::Auto => unreachable!("Auto must be resolved before send_one"),
        BackendArg::Twomemo => {
            // First send to a brand-new (peer, device) → bootstrap
            // implicitly and attach the resulting `KexCarrier` to
            // this outbound so it goes out as `<key kex='true'>`.
            // The peer's receive_first_message can then run X3DH
            // passive. Subsequent sends use the persisted session
            // and emit `kex='false'`.
            let kex = if store
                .load_session_snapshot(peer_jid.as_str(), device)
                .map_err(|e| anyhow!("load_session: {e}"))?
                .is_none()
            {
                match bootstrap_session(client, store, peer_jid, device, backend).await? {
                    FreshKex::Twomemo(k) => Some(k),
                    FreshKex::Oldmemo(_) => unreachable!("backend mismatch"),
                }
            } else {
                None
            };
            let encrypted = encrypt_to_peer(
                store,
                own_device_id,
                peer_jid.as_str(),
                device,
                body,
                kex,
                random_priv_provider(16),
            )?;
            // SPEC §4.3 — sibling signed-caps so a Westron-aware peer
            // can renegotiate the spec lock without round-tripping
            // through PEP. Legacy clients ignore the unknown payload.
            // Best-effort: if caps_for_self fails (shouldn't, the
            // store identity is loaded by here), fall back to the
            // plain send.
            match caps_for_self(store, own_device_id) {
                Ok(caps) => {
                    send_encrypted_with_caps(client, peer_jid.clone(), &encrypted, &caps)
                        .await
                        .map_err(|e| anyhow!("send_encrypted_with_caps: {e}"))?;
                }
                Err(_) => {
                    send_encrypted(client, peer_jid.clone(), &encrypted)
                        .await
                        .map_err(|e| anyhow!("send_encrypted: {e}"))?;
                }
            }
        }
        BackendArg::Oldmemo => {
            let kex = if store
                .load_oldmemo_session_snapshot(peer_jid.as_str(), device)
                .map_err(|e| anyhow!("load_oldmemo_session: {e}"))?
                .is_none()
            {
                match bootstrap_session(client, store, peer_jid, device, backend).await? {
                    FreshKex::Oldmemo(k) => Some(k),
                    FreshKex::Twomemo(_) => unreachable!("backend mismatch"),
                }
            } else {
                None
            };
            let encrypted = encrypt_to_peer_oldmemo(
                store,
                own_device_id,
                peer_jid.as_str(),
                device,
                body,
                kex,
                random_priv_provider(16),
            )?;
            match caps_for_self(store, own_device_id) {
                Ok(caps) => {
                    send_encrypted_old_with_caps(client, peer_jid.clone(), &encrypted, &caps)
                        .await
                        .map_err(|e| anyhow!("send_encrypted_old_with_caps: {e}"))?;
                }
                Err(_) => {
                    send_encrypted_old(client, peer_jid.clone(), &encrypted)
                        .await
                        .map_err(|e| anyhow!("send_encrypted_old: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Connect / identity (mirror of main.rs helpers, kept here so the
// daemon is self-contained and easy to evolve independently)
// ---------------------------------------------------------------------------

fn open_store(store_path: &Path) -> Result<Store> {
    Store::open(store_path).with_context(|| format!("open store {store_path:?}"))
}

fn ensure_local_identity(
    bare_jid: &BareJid,
    store: &mut Store,
    device_id_hint: Option<u32>,
    opk_count: u32,
) -> Result<u32> {
    let identity = if let Some(id) = store.get_identity()? {
        id
    } else {
        // Constrain device id to i32::MAX so the wire form stays unsigned
        // even on clients that reinterpret high-bit ids via i64 (Monal-iOS
        // sign-extends signed i32 in PEP `bundles:<id>` node lookups,
        // landing on the wrong PEP node — see ejabberd trace).
        let device_id = device_id_hint.unwrap_or_else(|| OsRng.next_u32() & 0x7FFFFFFF);
        install_identity_random(store, bare_jid.as_str(), device_id, opk_count, &mut OsRng)
            .context("install_identity_random")?
    };
    let _added = replenish_opks(store, REPLENISH_TARGET, &mut OsRng)?;
    Ok(identity.device_id)
}

async fn connect(cfg: &DaemonConfig) -> Client {
    if let Some(addr) = &cfg.insecure_tcp {
        omemo_pep::connect_plaintext(cfg.bare_jid.clone(), cfg.password.clone(), addr.clone())
    } else if let Some(addr) = &cfg.starttls_addr {
        omemo_pep::connect_starttls_addr(cfg.bare_jid.clone(), cfg.password.clone(), addr.clone())
    } else {
        omemo_pep::connect_starttls(cfg.bare_jid.clone(), cfg.password.clone())
    }
}

async fn await_online(client: &mut Client) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(event) = client.next().await {
            if matches!(event, XmppEvent::Online { .. }) {
                return Ok(());
            }
        }
        Err(anyhow!("client stream ended before Online event"))
    })
    .await
    .map_err(|_| anyhow!("login timed out"))?
}

async fn announce_presence(client: &mut Client) -> Result<()> {
    use xmpp_parsers::presence::Presence;
    client
        .send_stanza(Presence::available().into())
        .await
        .context("send initial presence")?;
    Ok(())
}

async fn publish_identity(client: &mut Client, store: &Store, device_id: u32) -> Result<()> {
    let device_list = DeviceList {
        devices: vec![Device {
            id: device_id,
            label: None,
            labelsig: None,
        }],
    };
    publish_device_list(client, &device_list)
        .await
        .map_err(|e| anyhow!("publish OMEMO 2 device list: {e}"))?;
    publish_my_bundle(store, client, device_id)
        .await
        .map_err(|e| anyhow!("publish OMEMO 2 bundle: {e}"))?;

    let old_list = OldDeviceList {
        devices: vec![device_id],
    };
    publish_old_device_list(client, &old_list)
        .await
        .map_err(|e| anyhow!("publish OMEMO 0.3 device list: {e}"))?;
    let old_bundle =
        omemo_pep::old_bundle_from_store(store).map_err(|e| anyhow!("old_bundle: {e}"))?;
    publish_old_bundle(client, device_id, &old_bundle)
        .await
        .map_err(|e| anyhow!("publish OMEMO 0.3 bundle: {e}"))?;
    Ok(())
}

fn random_priv_provider(count: usize) -> Box<dyn DhPrivProvider> {
    let privs: Vec<[u8; 32]> = (0..count)
        .map(|_| {
            let mut p = [0u8; 32];
            OsRng.fill_bytes(&mut p);
            p
        })
        .collect();
    omemo_twomemo::fixed_priv_provider(privs)
}

trait BareJidExt {
    fn from_str_strict(s: &str) -> Result<BareJid>;
}
impl BareJidExt for BareJid {
    fn from_str_strict(s: &str) -> Result<BareJid> {
        use std::str::FromStr;
        BareJid::from_str(s).map_err(|e| anyhow!("invalid bare JID `{s}`: {e}"))
    }
}
