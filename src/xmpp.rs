//! Connection, OMEMO 2 encryption and JSON-RPC methods of corvus-xmpp.
//!
//! One `jsonRpc` process is one XMPP account (one bare JID). The program keeps
//! one stream to the server, reconnects with backoff, publishes its OMEMO 2
//! device list and bundle, and encrypts outgoing messages for every OMEMO 2
//! device of a peer or room occupant. A message that cannot be encrypted is
//! refused with the `plaintext confirmation required: ...` error unless the
//! caller retries with `allowPlaintext: true`.

use crate::{accounts, attachments, envelope, protocol};
use base64::Engine;
use futures_util::StreamExt;
use jid::{BareJid, Jid};
use omemo_doubleratchet::dh_ratchet::DhPrivProvider;
use omemo_pep::{
    bootstrap_and_save_active, bootstrap_and_save_active_oldmemo, caps_for_self, encrypt_to_peers,
    encrypt_to_peers_content, encrypt_to_peers_oldmemo, fetch_bundle, fetch_device_list,
    fetch_old_bundle, fetch_old_device_list, inbound_kind, inbound_kind_oldmemo,
    install_identity_random, old_bundle_from_store, parse_encrypted_message, publish_device_list,
    publish_my_bundle, publish_old_bundle, publish_old_device_list, receive_first_message,
    receive_first_message_oldmemo, receive_followup, receive_followup_oldmemo,
    receive_repeated_kex_followup, replenish_opks, send_encrypted, send_encrypted_old,
    send_encrypted_with_caps, x3dh_state_from_store, Backend, Client, Device, DeviceList,
    Encrypted, EncryptedAny, Event as XmppEvent, InboundKind, InboundOldKind, IqRequest,
    IqResponse, KexCarrier, KexCarrierOld, MucEvent, MucRoom, OldDeviceList, OldEncrypted,
    PeerSpec, PeerSpecOld, PepError, Stanza, Store, TrustPolicy, TrustState,
};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use xmpp_parsers::avatar::{Data as AvatarData, Info as AvatarInfo, Metadata as AvatarMetadata};
use xmpp_parsers::hashes::Sha1HexAttribute;
use xmpp_parsers::iq::Iq;
use xmpp_parsers::message::{Lang, Message as XmppMessage, MessageType};
use xmpp_parsers::minidom::Element;
use xmpp_parsers::ns;
use xmpp_parsers::presence::{Presence, Type as PresenceType};
use xmpp_parsers::pubsub::pubsub::{Item, Items, PubSub, Publish};
use xmpp_parsers::pubsub::{ItemId, NodeName};
use xmpp_parsers::roster::{Ask, Roster, Subscription};
use xmpp_parsers::vcard::VCard;

const REPLENISH_TARGET: u32 = 100;
const OPK_REFILL_THRESHOLD: u32 = 50;
const ONLINE_TIMEOUT: Duration = Duration::from_secs(60);
/// Upper bound of remembered OMEMO device ids per JID. A sender cannot grow the
/// trust store without limit by sending key exchanges with made-up device ids.
const MAX_DEVICES_PER_JID: usize = 64;

enum Command {
    Rpc { request: protocol::Request },
    Shutdown,
}

enum Wake {
    Command(Option<Command>),
    Event(Option<XmppEvent>),
    OpkCheck,
}

/// Cached HTTP File Upload component of the server.
#[derive(Clone, Debug)]
struct UploadService {
    jid: Jid,
    max_file_size: Option<u64>,
}

/// One account's state that survives reconnects. The stream itself lives only
/// inside one connection attempt.
struct Session {
    account: String,
    own_jid: BareJid,
    own_jid_str: String,
    own_device_id: u32,
    store: Store,
    rooms: HashMap<BareJid, MucRoom>,
    room_names: HashMap<BareJid, String>,
    contacts: HashMap<String, String>,
    pending_requests: HashMap<String, String>,
    upload_service: Option<UploadService>,
    muc_service: Option<BareJid>,
    out: mpsc::UnboundedSender<Value>,
}

impl Session {
    fn notify(&self, method: &str, params: Value) {
        let _ = self.out.send(protocol::notification(method, params));
    }

    fn notify_receive(&self, incoming: envelope::Incoming) {
        if let Some(value) = incoming.to_envelope() {
            self.notify("receive", json!({"envelope": value}));
        }
    }

    fn notify_rooms_changed(&self) {
        self.notify("roomsChanged", json!({}));
    }

    /// Parses decrypted content (body, file sharing, OOB), stores attachment
    /// metadata and sends the envelope when there is something to show.
    fn notify_content(
        &self,
        group: Option<envelope::Group>,
        sender_nick: String,
        sender_key: String,
        content_xml: &str,
        ts_ms: i64,
        encrypted: bool,
    ) {
        let (body, incoming_attachments, dropped) =
            attachments::parse_and_store(&self.account, content_xml);
        if dropped {
            return;
        }
        if body.trim().is_empty() && incoming_attachments.is_empty() {
            return;
        }
        self.notify_receive(envelope::Incoming {
            group,
            sender_nick,
            sender_key,
            body,
            attachments: incoming_attachments,
            ts_ms,
            encrypted,
        });
    }

    async fn after_connected(&mut self, client: &mut Client) -> Result<(), String> {
        if let Err(e) = fetch_roster(client, self).await {
            eprintln!("corvus-xmpp: cannot load the contact list: {e}");
        }
        announce_presence(client).await?;
        publish_identity(client, &self.store, self.own_device_id).await?;
        // Re-join rooms that were open before the stream dropped.
        let room_jids: Vec<BareJid> = self.rooms.keys().cloned().collect();
        for room_jid in room_jids {
            if let Some(room) = self.rooms.get_mut(&room_jid) {
                room.occupants.clear();
                if let Err(e) = room.send_join(client).await {
                    eprintln!("corvus-xmpp: cannot re-join {room_jid}: {e}");
                }
            }
        }
        self.notify_rooms_changed();
        Ok(())
    }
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

fn ensure_local_identity(own_jid: &BareJid, store: &mut Store) -> Result<u32, String> {
    let identity = match store
        .get_identity()
        .map_err(|e| format!("cannot read the OMEMO identity: {e}"))?
    {
        Some(identity) => identity,
        None => {
            // Keep the id inside i32::MAX: some clients read it as signed.
            let device_id = OsRng.next_u32() & 0x7FFF_FFFF;
            install_identity_random(
                store,
                own_jid.as_str(),
                device_id,
                REPLENISH_TARGET,
                &mut OsRng,
            )
            .map_err(|e| format!("cannot create the OMEMO identity: {e}"))?
        }
    };
    replenish_opks(store, REPLENISH_TARGET, &mut OsRng)
        .map_err(|e| format!("cannot refill OMEMO one-time prekeys: {e}"))?;
    Ok(identity.device_id)
}

fn build_client(own_jid: &BareJid, server: &Option<String>, password: &str) -> Client {
    match server {
        Some(addr) => omemo_pep::connect_starttls_addr(own_jid.clone(), password, addr.clone()),
        None => omemo_pep::connect_starttls(own_jid.clone(), password),
    }
}

async fn await_online(client: &mut Client) -> Result<(), String> {
    tokio::time::timeout(ONLINE_TIMEOUT, async {
        while let Some(event) = client.next().await {
            if matches!(event, XmppEvent::Online { .. }) {
                return Ok(());
            }
        }
        Err("the stream ended before the server confirmed the login".to_string())
    })
    .await
    .map_err(|_| "login timed out".to_string())?
}

async fn announce_presence(client: &mut Client) -> Result<(), String> {
    client
        .send_stanza(Presence::available().into())
        .await
        .map_err(|e| format!("cannot send the initial presence: {e}"))?;
    Ok(())
}

async fn republish_old_bundle(
    client: &mut Client,
    store: &Store,
    device_id: u32,
) -> Result<(), String> {
    let bundle = old_bundle_from_store(store)
        .map_err(|e| format!("cannot build the OMEMO 0.3 bundle: {e}"))?;
    publish_old_bundle(client, device_id, &bundle)
        .await
        .map_err(|e| format!("cannot publish the OMEMO 0.3 bundle: {e}"))
}

async fn publish_old_identity(
    client: &mut Client,
    store: &Store,
    device_id: u32,
) -> Result<(), String> {
    let device_list = OldDeviceList {
        devices: vec![device_id],
    };
    publish_old_device_list(client, &device_list)
        .await
        .map_err(|e| format!("cannot publish the OMEMO 0.3 device list: {e}"))?;
    republish_old_bundle(client, store, device_id).await
}

async fn republish_bundles(client: &mut Client, store: &Store, device_id: u32) {
    if let Err(e) = publish_my_bundle(store, client, device_id).await {
        eprintln!("corvus-xmpp: cannot republish the OMEMO 2 bundle: {e}");
    }
    if let Err(e) = republish_old_bundle(client, store, device_id).await {
        eprintln!("corvus-xmpp: cannot republish the OMEMO 0.3 bundle: {e}");
    }
}

async fn publish_identity(
    client: &mut Client,
    store: &Store,
    device_id: u32,
) -> Result<(), String> {
    let device_list = DeviceList {
        devices: vec![Device {
            id: device_id,
            label: None,
            labelsig: None,
        }],
    };
    publish_device_list(client, &device_list)
        .await
        .map_err(|e| format!("cannot publish the OMEMO 2 device list: {e}"))?;
    publish_my_bundle(store, client, device_id)
        .await
        .map_err(|e| format!("cannot publish the OMEMO 2 bundle: {e}"))?;
    if let Err(e) = publish_old_identity(client, store, device_id).await {
        eprintln!("corvus-xmpp: {e}");
    }
    Ok(())
}

/// Connects, logs in and publishes the OMEMO data once. Used by `login` so a
/// wrong password or a server without PEP fails right away instead of storing
/// a broken account.
pub async fn login_check(
    account: &str,
    jid: &str,
    server: &Option<String>,
    password: &str,
) -> Result<(), String> {
    let own_jid: BareJid = jid
        .parse()
        .map_err(|e| format!("not a valid Jabber ID {jid:?}: {e}"))?;
    accounts::create_account_dir(account)?;
    let mut store = Store::open(accounts::omemo_store_path(account)?)
        .map_err(|e| format!("cannot open the OMEMO store: {e}"))?;
    let device_id = ensure_local_identity(&own_jid, &mut store)?;
    let mut client = build_client(&own_jid, server, password);
    await_online(&mut client).await?;
    announce_presence(&mut client).await?;
    publish_identity(&mut client, &store, device_id).await?;
    let _ = client.send_stanza(Presence::unavailable().into()).await;
    Ok(())
}

/// Runs the JSON-RPC daemon for one stored account.
pub async fn serve(account: &str) -> Result<(), String> {
    let config = accounts::load_config(account)?;
    let own_jid: BareJid = config
        .account
        .parse()
        .map_err(|e| format!("the account has an invalid Jabber ID: {e}"))?;
    let password = config
        .password
        .clone()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "the account has no password; log in again".to_string())?;
    accounts::create_account_dir(account)?;
    let mut store = Store::open(accounts::omemo_store_path(account)?)
        .map_err(|e| format!("cannot open the OMEMO store: {e}"))?;
    let own_device_id = ensure_local_identity(&own_jid, &mut store)?;

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(value) = out_rx.recv().await {
            let mut line = value.to_string();
            line.push('\n');
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.flush().await.is_err() {
                break;
            }
        }
    });

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Command>();
    let input_out = out_tx.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match protocol::parse_request(line) {
                Ok(request) => {
                    if cmd_tx.send(Command::Rpc { request }).is_err() {
                        break;
                    }
                }
                Err(message) => {
                    let _ = input_out.send(protocol::error(&None, message));
                }
            }
        }
        let _ = cmd_tx.send(Command::Shutdown);
    });

    let mut session = Session {
        account: account.to_owned(),
        own_jid: own_jid.clone(),
        own_jid_str: own_jid.to_string().to_lowercase(),
        own_device_id,
        store,
        rooms: HashMap::new(),
        room_names: HashMap::new(),
        contacts: HashMap::new(),
        pending_requests: HashMap::new(),
        upload_service: None,
        muc_service: None,
        out: out_tx.clone(),
    };

    let mut backoff_secs: u64 = 1;
    loop {
        let mut client = build_client(&session.own_jid, &config.server, &password);
        match await_online(&mut client).await {
            Ok(()) => {
                backoff_secs = 1;
                if let Err(e) = session.after_connected(&mut client).await {
                    eprintln!("corvus-xmpp: {e}");
                }
                let shutdown = run_connected(&mut client, &mut session, &mut cmd_rx).await?;
                if shutdown {
                    return Ok(());
                }
            }
            Err(e) => {
                eprintln!("corvus-xmpp: cannot connect: {e}");
            }
        }
        // Wait before the next attempt, answering queued requests with an
        // error instead of letting Corvus wait forever.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(backoff_secs);
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    None | Some(Command::Shutdown) => return Ok(()),
                    Some(Command::Rpc { request }) => {
                        let _ = session.out.send(protocol::error(
                            &request.id,
                            format!(
                                "the XMPP connection is not ready (request {} failed)",
                                request.method
                            ),
                        ));
                    }
                },
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        backoff_secs = (backoff_secs * 2).min(60);
    }
}

async fn run_connected(
    client: &mut Client,
    session: &mut Session,
    cmd_rx: &mut mpsc::UnboundedReceiver<Command>,
) -> Result<bool, String> {
    let mut opk_timer = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(60),
        Duration::from_secs(60),
    );
    opk_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let wake = tokio::select! {
            biased;
            cmd = cmd_rx.recv() => Wake::Command(cmd),
            event = client.next() => Wake::Event(event),
            _ = opk_timer.tick() => Wake::OpkCheck,
        };
        match wake {
            Wake::Command(None) | Wake::Command(Some(Command::Shutdown)) => {
                let room_jids: Vec<BareJid> = session.rooms.keys().cloned().collect();
                for room_jid in room_jids {
                    if let Some(room) = session.rooms.get(&room_jid) {
                        let _ = room.send_leave(client).await;
                    }
                }
                return Ok(true);
            }
            Wake::Command(Some(Command::Rpc { request })) => {
                let answer = match handle_rpc(client, session, request.clone()).await {
                    Ok(result) => protocol::response(&request.id, result),
                    Err(message) => protocol::error(&request.id, message),
                };
                let _ = session.out.send(answer);
            }
            Wake::OpkCheck => match session.store.count_unconsumed_opks() {
                Ok(count) if count < OPK_REFILL_THRESHOLD => {
                    if let Err(e) = replenish_opks(&mut session.store, REPLENISH_TARGET, &mut OsRng)
                    {
                        eprintln!("corvus-xmpp: cannot refill OMEMO prekeys: {e}");
                    }
                    republish_bundles(client, &session.store, session.own_device_id).await;
                }
                Ok(_) => {}
                Err(e) => eprintln!("corvus-xmpp: cannot read the OMEMO prekey count: {e}"),
            },
            Wake::Event(None) => return Ok(false),
            Wake::Event(Some(XmppEvent::Disconnected(e))) => {
                eprintln!("corvus-xmpp: connection lost: {e}");
                return Ok(false);
            }
            Wake::Event(Some(XmppEvent::Online { resumed, .. })) => {
                if !resumed {
                    if let Err(e) = session.after_connected(client).await {
                        eprintln!("corvus-xmpp: {e}");
                    }
                }
            }
            Wake::Event(Some(XmppEvent::Stanza(Stanza::Message(msg)))) => {
                if let Err(e) = handle_message(client, session, msg).await {
                    eprintln!("corvus-xmpp: inbound message: {e}");
                }
            }
            Wake::Event(Some(XmppEvent::Stanza(Stanza::Presence(presence)))) => {
                if let Err(e) = handle_presence(client, session, &presence).await {
                    eprintln!("corvus-xmpp: inbound presence: {e}");
                }
            }
            Wake::Event(Some(XmppEvent::Stanza(Stanza::Iq(iq)))) => {
                if let Err(e) = handle_iq(client, session, iq).await {
                    eprintln!("corvus-xmpp: inbound iq: {e}");
                }
            }
        }
    }
}

fn param<'a>(params: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(value) = params.get(*key).and_then(Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn recipient_param(params: &Value) -> Option<&str> {
    for key in ["recipient", "recipients"] {
        match params.get(key) {
            Some(Value::String(value)) if !value.trim().is_empty() => return Some(value.trim()),
            Some(Value::Array(items)) => {
                if let Some(value) = items
                    .iter()
                    .filter_map(Value::as_str)
                    .find(|v| !v.trim().is_empty())
                {
                    return Some(value.trim());
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_room(raw: &str) -> Result<BareJid, String> {
    let raw = raw.trim();
    let raw = raw.strip_prefix("g:").unwrap_or(raw).trim();
    if raw.is_empty() {
        return Err("the room JID is empty".into());
    }
    if !raw.contains('@') {
        return Err(format!(
            "not a valid room JID (expected room@conference.server): {raw:?}"
        ));
    }
    let normalized =
        accounts::normalize_jid(raw).map_err(|e| format!("not a valid room JID {raw:?}: {e}"))?;
    normalized
        .parse()
        .map_err(|e| format!("not a valid room JID {raw:?}: {e}"))
}

fn normalize_nick(raw: Option<&str>, own_jid: &BareJid) -> Result<String, String> {
    let nick = match raw {
        Some(value) => value.trim().to_string(),
        None => own_jid
            .as_str()
            .split_once('@')
            .map(|(local, _)| local.to_string())
            .filter(|local| !local.is_empty())
            .unwrap_or_else(|| "corvus".to_string()),
    };
    if nick.is_empty() || nick.len() > 64 {
        return Err("not a valid room nickname".into());
    }
    if nick
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | ':'))
    {
        return Err(format!("not a valid room nickname: {nick:?}"));
    }
    Ok(nick)
}

async fn iq_request(
    client: &mut Client,
    to: Option<Jid>,
    request: IqRequest,
) -> Result<Option<Element>, String> {
    let token = client.send_iq(to, request).await;
    let mut token = Box::pin(token);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        tokio::select! {
            biased;
            response = &mut token => match response {
                Ok(IqResponse::Result(payload)) => return Ok(payload),
                Ok(IqResponse::Error(error)) => {
                    return Err(format!("the server refused the request: {error:?}"));
                }
                Err(error) => return Err(format!("cannot receive the answer: {error}")),
            },
            event = client.next_buffering() => match event {
                Some(_) => continue,
                None => return Err("the stream ended while waiting for an answer".into()),
            },
            _ = tokio::time::sleep_until(deadline) => {
                return Err("the server did not answer the request".into());
            }
        }
    }
}

async fn iq_get(client: &mut Client, to: Jid, payload: Element) -> Result<Option<Element>, String> {
    iq_request(client, Some(to), IqRequest::Get(payload)).await
}

/// Roster pushes come from the account's own bare JID or from its server
/// domain. A push from any other sender must be ignored.
fn is_own_roster_sender(from: Option<&Jid>, own_jid: &BareJid) -> bool {
    match from {
        None => true,
        Some(jid) => {
            let bare = jid.to_bare();
            if &bare == own_jid {
                return true;
            }
            // The server domain must be a bare domain JID, not a full JID.
            jid.try_as_full().is_err()
                && bare.node().is_none()
                && bare
                    .domain()
                    .to_string()
                    .eq_ignore_ascii_case(own_jid.domain().as_ref())
        }
    }
}

/// True for a domain-only JID on the account's own server or one of its
/// subdomains, such as `pubsub.example.org` or `upload.example.org` for
/// `alice@example.org`. Such JIDs are server components, not people.
fn is_local_service_jid(jid: &BareJid, own_jid: &BareJid) -> bool {
    if jid.node().is_some() {
        return false;
    }
    let domain = jid.domain().to_string().to_ascii_lowercase();
    let own_domain = own_jid.domain().to_string().to_ascii_lowercase();
    domain == own_domain || domain.ends_with(&format!(".{own_domain}"))
}

/// Roster requests are addressed to the own bare JID. Servers such as ejabberd
/// then answer from that JID, which is the sender the IQ tracker matches.
async fn fetch_roster(client: &mut Client, session: &mut Session) -> Result<(), String> {
    let query = Element::from_str("<query xmlns='jabber:iq:roster'/>")
        .map_err(|e| format!("cannot build the roster query: {e}"))?;
    let self_jid = Jid::from(session.own_jid.clone());
    let Some(payload) = iq_request(client, Some(self_jid), IqRequest::Get(query)).await? else {
        return Ok(());
    };
    let roster =
        Roster::try_from(payload).map_err(|e| format!("cannot read the contact list: {e}"))?;
    if apply_roster(session, &roster) {
        session.notify("contactsChanged", json!({}));
    }
    Ok(())
}

/// Applies roster items from a roster result or a roster push to the in-memory
/// contact list. Turns visible contact changes into `true`.
fn apply_roster(session: &mut Session, roster: &Roster) -> bool {
    let mut changed = false;
    for item in &roster.items {
        let jid = item.jid.to_string().to_lowercase();
        if jid == session.own_jid_str {
            continue;
        }
        let key = envelope::direct_key(&jid);
        // Server components such as the pubsub service are not chat contacts,
        // even if the server keeps a roster entry for their presence
        // subscription.
        if is_local_service_jid(&item.jid, &session.own_jid) {
            let removed_contact = session.contacts.remove(&key).is_some();
            let removed_pending = session.pending_requests.remove(&key).is_some();
            if removed_contact || removed_pending {
                changed = true;
            }
            continue;
        }
        if item.subscription == Subscription::Remove {
            let removed_contact = session.contacts.remove(&key).is_some();
            let removed_pending = session.pending_requests.remove(&key).is_some();
            if removed_contact || removed_pending {
                changed = true;
            }
            continue;
        }
        // An item with no subscription and no outgoing request is not a
        // confirmed contact. Do not turn an unanswered request into a contact.
        if item.subscription == Subscription::None && item.ask != Ask::Subscribe {
            continue;
        }
        if session.pending_requests.remove(&key).is_some() {
            changed = true;
        }
        if session.contacts.insert(key, jid.clone()).as_deref() != Some(jid.as_str()) {
            changed = true;
        }
    }
    changed
}

/// Adds the contact to the server-side roster (RFC 6121). The server answers
/// with a roster push and the IQ result.
async fn add_roster_item(
    client: &mut Client,
    own_jid: &BareJid,
    jid_str: &str,
) -> Result<(), String> {
    let jid: BareJid = jid_str
        .parse()
        .map_err(|e| format!("not a valid Jabber ID {jid_str:?}: {e}"))?;
    let query = Element::from_str(&format!(
        "<query xmlns='jabber:iq:roster'><item jid='{}'/></query>",
        attachments::xml_escape_attr(jid.as_str())
    ))
    .map_err(|e| format!("cannot build the roster item: {e}"))?;
    let self_jid = Jid::from(own_jid.clone());
    iq_request(client, Some(self_jid), IqRequest::Set(query)).await?;
    Ok(())
}

/// Makes a direct peer a confirmed contact: adds the item to the server roster
/// and subscribes to the peer's presence. Errors are logged and do not fail
/// the message that was already sent.
async fn ensure_contact(client: &mut Client, session: &mut Session, jid_str: &str) {
    let key = envelope::direct_key(jid_str);
    let known = session.contacts.contains_key(&key);
    if !known {
        if let Err(e) = add_roster_item(client, &session.own_jid, jid_str).await {
            eprintln!("corvus-xmpp: cannot add {jid_str} to the contact list: {e}");
        }
        if let Ok(jid) = jid_str.parse::<BareJid>() {
            if let Err(e) = client
                .send_stanza(Presence::subscribe().with_to(Jid::from(jid)).into())
                .await
            {
                eprintln!("corvus-xmpp: cannot subscribe to {jid_str}: {e}");
            }
        }
    }
    let was_pending = session.pending_requests.remove(&key).is_some();
    let changed = session.contacts.insert(key, jid_str.to_owned()).as_deref() != Some(jid_str);
    if changed || was_pending {
        session.notify("contactsChanged", json!({}));
    }
}

async fn handle_iq(client: &mut Client, session: &mut Session, iq: Iq) -> Result<(), String> {
    if let Iq::Set {
        from, id, payload, ..
    } = iq
    {
        if payload.name() == "query" && payload.ns() == ns::ROSTER {
            if !is_own_roster_sender(from.as_ref(), &session.own_jid) {
                return Err(format!(
                    "ignored a roster push from {}",
                    from.as_ref()
                        .map(Jid::to_string)
                        .unwrap_or_else(|| "(no sender)".to_owned())
                ));
            }
            let roster = Roster::try_from(payload)
                .map_err(|e| format!("cannot read the contact list push: {e}"))?;
            if apply_roster(session, &roster) {
                session.notify("contactsChanged", json!({}));
            }
            let to = from.unwrap_or_else(|| Jid::from(session.own_jid.clone()));
            client
                .send_stanza(Iq::empty_result(to, id).into())
                .await
                .map_err(|e| format!("cannot answer the contact list push: {e}"))?;
        }
    }
    Ok(())
}

fn disco_query(ns: &str) -> Result<Element, String> {
    Element::from_str(&format!("<query xmlns='{ns}'/>"))
        .map_err(|e| format!("cannot build the disco query: {e}"))
}

/// Finds the HTTP File Upload component (XEP-0363) of the server. The server
/// domain itself or one of its disco#items components can be the upload
/// service; the result is cached for the connection.
async fn upload_service(
    client: &mut Client,
    session: &mut Session,
) -> Result<UploadService, String> {
    if let Some(service) = &session.upload_service {
        return Ok(service.clone());
    }
    let domain = session.own_jid.domain().to_string();
    let domain_jid: Jid = domain
        .parse()
        .map_err(|e| format!("not a valid server domain {domain:?}: {e}"))?;
    let mut found: Option<UploadService> = None;
    let mut last_error = None;
    let info_query = disco_query(attachments::NS_DISCO_INFO)?;
    match iq_get(client, domain_jid.clone(), info_query).await {
        Ok(Some(payload)) => {
            if let Ok(info) = attachments::parse_disco_info(&String::from(&payload)) {
                if info.upload {
                    found = Some(UploadService {
                        jid: domain_jid.clone(),
                        max_file_size: info.max_file_size,
                    });
                }
            }
        }
        Ok(None) => {}
        Err(error) => last_error = Some(error),
    }
    if found.is_none() {
        let items_query = disco_query(attachments::NS_DISCO_ITEMS)?;
        match iq_get(client, domain_jid, items_query).await {
            Ok(Some(payload)) => {
                if let Ok(items) = attachments::parse_disco_items(&String::from(&payload)) {
                    for item in items.into_iter().take(32) {
                        if found.is_some() {
                            break;
                        }
                        let Ok(jid) = item.parse::<Jid>() else {
                            continue;
                        };
                        let query = disco_query(attachments::NS_DISCO_INFO)?;
                        match iq_get(client, jid.clone(), query).await {
                            Ok(Some(payload)) => {
                                if let Ok(info) =
                                    attachments::parse_disco_info(&String::from(&payload))
                                {
                                    if info.upload {
                                        found = Some(UploadService {
                                            jid: jid.clone(),
                                            max_file_size: info.max_file_size,
                                        });
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                eprintln!("corvus-xmpp: cannot query the upload candidate {item}: {error}");
                            }
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(error) => {
                if last_error.is_none() {
                    last_error = Some(error);
                }
            }
        }
    }
    if let Some(service) = found {
        session.upload_service = Some(service.clone());
        return Ok(service);
    }
    Err(last_error
        .unwrap_or_else(|| "the XMPP server offers no HTTP file upload (XEP-0363)".into()))
}

/// Finds the group chat (MUC) service of the server. The server domain itself
/// or one of its disco#items components can be the service; the result is
/// cached for the connection.
async fn muc_service(client: &mut Client, session: &mut Session) -> Result<BareJid, String> {
    if let Some(service) = &session.muc_service {
        return Ok(service.clone());
    }
    let domain = session.own_jid.domain().to_string();
    let domain_jid: Jid = domain
        .parse()
        .map_err(|e| format!("not a valid server domain {domain:?}: {e}"))?;
    let info_query = disco_query(attachments::NS_DISCO_INFO)?;
    match iq_get(client, domain_jid.clone(), info_query).await {
        Ok(Some(payload)) => {
            if attachments::parse_disco_info(&String::from(&payload))
                .map(|info| info.conference)
                .unwrap_or(false)
            {
                let service: BareJid = domain
                    .parse()
                    .map_err(|e| format!("not a valid group chat service {domain:?}: {e}"))?;
                session.muc_service = Some(service.clone());
                return Ok(service);
            }
        }
        Ok(None) => {}
        Err(error) => eprintln!("corvus-xmpp: cannot query the server info: {error}"),
    }
    let items_query = disco_query(attachments::NS_DISCO_ITEMS)?;
    match iq_get(client, domain_jid, items_query).await {
        Ok(Some(payload)) => {
            if let Ok(items) = attachments::parse_disco_rooms(&String::from(&payload)) {
                for item in items.into_iter().take(32) {
                    let Ok(jid) = item.jid.parse::<Jid>() else {
                        continue;
                    };
                    let query = disco_query(attachments::NS_DISCO_INFO)?;
                    match iq_get(client, jid, query).await {
                        Ok(Some(payload)) => {
                            if attachments::parse_disco_info(&String::from(&payload))
                                .map(|info| info.conference)
                                .unwrap_or(false)
                            {
                                if let Ok(service) = item.jid.parse::<BareJid>() {
                                    session.muc_service = Some(service.clone());
                                    return Ok(service);
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            eprintln!(
                                "corvus-xmpp: cannot query the component {}: {error}",
                                item.jid
                            );
                        }
                    }
                }
            }
        }
        Ok(None) => {}
        Err(error) => eprintln!("corvus-xmpp: cannot list the server components: {error}"),
    }
    // Many servers use the conventional conference.<domain> name even when
    // their component list is not readable.
    let fallback = format!("conference.{domain}");
    if let Ok(jid) = fallback.parse::<Jid>() {
        let query = disco_query(attachments::NS_DISCO_INFO)?;
        if let Ok(Some(payload)) = iq_get(client, jid, query).await {
            if attachments::parse_disco_info(&String::from(&payload))
                .map(|info| info.conference)
                .unwrap_or(false)
            {
                let service: BareJid = fallback
                    .parse()
                    .map_err(|e| format!("not a valid group chat service {fallback:?}: {e}"))?;
                session.muc_service = Some(service.clone());
                return Ok(service);
            }
        }
    }
    Err("the XMPP server offers no group chat service (MUC)".into())
}

/// Returns the public rooms of the server's MUC service (XEP-0045 §6.1).
async fn list_public_rooms(client: &mut Client, session: &mut Session) -> Result<Value, String> {
    let service = muc_service(client, session).await?;
    let query = disco_query(attachments::NS_DISCO_ITEMS)?;
    let payload = iq_get(client, Jid::from(service), query)
        .await?
        .ok_or("the group chat service sent no room list")?;
    let items = attachments::parse_disco_rooms(&String::from(&payload))?;
    let mut rooms: Vec<Value> = Vec::new();
    for item in items.into_iter().take(1000) {
        let Ok(room) = item.jid.parse::<BareJid>() else {
            continue;
        };
        let local = room
            .as_str()
            .split_once('@')
            .map(|(local, _)| local)
            .unwrap_or(room.as_str());
        let name = if item.name.trim().is_empty() {
            local.to_owned()
        } else {
            item.name.trim().to_owned()
        };
        let joined = session.rooms.contains_key(&room)
            || session
                .rooms
                .keys()
                .any(|known| known.to_string().eq_ignore_ascii_case(room.as_str()));
        rooms.push(json!({
            "roomId": room.to_string(),
            "name": name,
            "joined": joined,
        }));
    }
    rooms.sort_by(|a, b| {
        let a_name = a["name"].as_str().unwrap_or("").to_lowercase();
        let b_name = b["name"].as_str().unwrap_or("").to_lowercase();
        a_name
            .cmp(&b_name)
            .then_with(|| a["roomId"].as_str().cmp(&b["roomId"].as_str()))
    });
    Ok(json!({"rooms": rooms}))
}

/// Turns a group name into a room localpart (a-z, 0-9 and '-').
fn room_localpart(name: &str) -> String {
    let mut text = String::new();
    for ch in name.trim().chars() {
        match ch {
            'ä' | 'Ä' => text.push_str("ae"),
            'ö' | 'Ö' => text.push_str("oe"),
            'ü' | 'Ü' => text.push_str("ue"),
            'ß' => text.push_str("ss"),
            other => text.push(other),
        }
    }
    let mut slug = String::new();
    let mut dash = false;
    for ch in text.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            if slug.len() >= 48 {
                break;
            }
            slug.push(ch);
            dash = false;
        } else if !slug.is_empty() && !dash && slug.len() < 48 {
            slug.push('-');
            dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_owned();
    if slug.is_empty() {
        "group".to_owned()
    } else {
        slug
    }
}

async fn room_exists(client: &mut Client, room: &BareJid) -> bool {
    let Ok(query) = disco_query(attachments::NS_DISCO_INFO) else {
        return false;
    };
    matches!(
        iq_get(client, Jid::from(room.clone()), query).await,
        Ok(Some(_))
    )
}

/// Submits the instant-room configuration with the room name and topic.
async fn configure_created_room(
    client: &mut Client,
    room: &BareJid,
    name: &str,
    topic: &str,
) -> Result<(), String> {
    let mut xml = String::from(
        "<query xmlns='http://jabber.org/protocol/muc#owner'>\
         <x xmlns='jabber:x:data' type='submit'>\
         <field var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>\
         <field var='muc#roomconfig_whois'><value>anyone</value></field>",
    );
    if !name.trim().is_empty() {
        xml.push_str(&format!(
            "<field var='muc#roomconfig_roomname'><value>{}</value></field>",
            attachments::xml_escape_text(name.trim())
        ));
    }
    if !topic.trim().is_empty() {
        xml.push_str(&format!(
            "<field var='muc#roomconfig_roomdesc'><value>{}</value></field>",
            attachments::xml_escape_text(topic.trim())
        ));
    }
    xml.push_str("</x></query>");
    let payload =
        Element::from_str(&xml).map_err(|e| format!("cannot build the room config: {e}"))?;
    let iq = Iq::Set {
        from: None,
        to: Some(Jid::from(room.clone())),
        id: "muc-create-config".to_owned(),
        payload,
    };
    client
        .send_stanza(iq.into())
        .await
        .map_err(|e| format!("cannot configure {room}: {e}"))?;
    Ok(())
}

async fn join_room(
    client: &mut Client,
    session: &mut Session,
    params: &Value,
) -> Result<Value, String> {
    let raw = param(params, &["roomId", "room"]).ok_or("no room given")?;
    let room = parse_room(raw)?;
    let mut name = param(params, &["name", "roomName"])
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    if session.rooms.contains_key(&room) {
        if let Some(name) = name.take() {
            session.room_names.entry(room.clone()).or_insert(name);
        }
        return Ok(json!({"roomId": room.to_string()}));
    }
    let nick = normalize_nick(params.get("nick").and_then(Value::as_str), &session.own_jid)?;
    let muc = MucRoom::new(room.clone(), nick);
    muc.send_join(client)
        .await
        .map_err(|e| format!("cannot join {room}: {e}"))?;
    if let Some(name) = name {
        session.room_names.insert(room.clone(), name);
    }
    session.rooms.insert(room.clone(), muc);
    session.notify_rooms_changed();
    Ok(json!({"roomId": room.to_string()}))
}

async fn create_room(
    client: &mut Client,
    session: &mut Session,
    params: &Value,
) -> Result<Value, String> {
    let raw_id = param(params, &["roomId", "room"])
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let raw_name = param(params, &["name", "roomName"])
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let service = muc_service(client, session).await?;
    let room = if let Some(id) = raw_id {
        if id.contains('@') {
            parse_room(id)?
        } else {
            let local = room_localpart(id.strip_prefix("g:").unwrap_or(id));
            format!("{local}@{service}")
                .parse::<BareJid>()
                .map_err(|e| format!("not a valid room JID {local}@{service}: {e}"))?
        }
    } else if let Some(name) = raw_name {
        let local = room_localpart(name);
        let mut room = format!("{local}@{service}")
            .parse::<BareJid>()
            .map_err(|e| format!("not a valid room JID {local}@{service}: {e}"))?;
        for n in 2..=50 {
            if !room_exists(client, &room).await {
                break;
            }
            let candidate = format!("{local}-{n}");
            room = format!("{candidate}@{service}")
                .parse::<BareJid>()
                .map_err(|e| format!("not a valid room JID {candidate}@{service}: {e}"))?;
        }
        room
    } else {
        return Err("no group name given".into());
    };
    let display_name = raw_name.map(str::to_owned).unwrap_or_else(|| {
        room.as_str()
            .split_once('@')
            .map(|(local, _)| local.to_owned())
            .unwrap_or_else(|| room.to_string())
    });
    let topic = params
        .get("topic")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if session.rooms.contains_key(&room) {
        session
            .room_names
            .entry(room.clone())
            .or_insert_with(|| display_name.clone());
        return Ok(json!({"roomId": room.to_string()}));
    }
    let nick = normalize_nick(params.get("nick").and_then(Value::as_str), &session.own_jid)?;
    let muc = MucRoom::new(room.clone(), nick);
    muc.send_join(client)
        .await
        .map_err(|e| format!("cannot create {room}: {e}"))?;
    configure_created_room(client, &room, &display_name, topic).await?;
    session.room_names.insert(room.clone(), display_name);
    session.rooms.insert(room.clone(), muc);
    session.notify_rooms_changed();
    Ok(json!({"roomId": room.to_string()}))
}

async fn request_upload_slot(
    client: &mut Client,
    session: &mut Session,
    filename: &str,
    size: u64,
    content_type: &str,
) -> Result<attachments::UploadSlot, String> {
    let service = upload_service(client, session).await?;
    if let Some(max) = service.max_file_size {
        if size > max {
            return Err(format!(
                "the attachment is too large for the server (limit {:.1} MiB)",
                max as f64 / (1024.0 * 1024.0)
            ));
        }
    }
    let request = attachments::slot_request_xml(filename, size, content_type);
    let request =
        Element::from_str(&request).map_err(|e| format!("cannot build the upload request: {e}"))?;
    let answer = iq_get(client, service.jid, request).await?;
    let payload = answer.ok_or("the upload server returned an empty answer")?;
    attachments::parse_slot_xml(&String::from(&payload))
}

/// Uploads bytes to one HTTP File Upload slot and returns the GET URL.
async fn upload_to_slot(
    client: &mut Client,
    session: &mut Session,
    filename: &str,
    content_type: &str,
    bytes: Vec<u8>,
) -> Result<String, String> {
    let slot =
        request_upload_slot(client, session, filename, bytes.len() as u64, content_type).await?;
    let put_url = slot.put_url.clone();
    let headers = slot.headers.clone();
    let content_type = content_type.to_owned();
    tokio::task::spawn_blocking(move || {
        attachments::http_put(&put_url, &headers, &content_type, &bytes)
    })
    .await
    .map_err(|e| format!("the upload task failed: {e}"))??;
    Ok(slot.get_url)
}

/// Extension of a file name when it is safe for an upload slot name.
fn upload_extension(filename: &str) -> Option<&str> {
    let (_, extension) = filename.rsplit_once('.')?;
    if extension.is_empty()
        || extension.len() > 16
        || !extension.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(extension)
}

/// Metadata sent in the upload slot request. The server must not learn the
/// full file name or content type of an encrypted upload; the real values
/// travel inside the encrypted message. Keep the extension in the URL name
/// because clients such as Gajim derive the saved file name from the URL.
fn upload_slot_metadata<'a>(
    filename: &str,
    content_type: &'a str,
    encrypted: bool,
) -> (String, &'a str) {
    if encrypted {
        let slot_name = match upload_extension(filename) {
            Some(extension) => format!("attachment.{extension}"),
            None => "attachment".to_owned(),
        };
        (slot_name, "application/octet-stream")
    } else {
        (filename.to_owned(), content_type)
    }
}

/// Reads, optionally encrypts and uploads one file.
///
/// Encrypted uploads create two ciphertexts: AES-256-CBC-PKCS7 for SFS/ESFS
/// (QXmpp/Kaidan) and AES-256-GCM with an appended tag for the `aesgcm://`
/// URL (XEP-0454, used by Gajim and body-only fallbacks).
async fn upload_attachment(
    client: &mut Client,
    session: &mut Session,
    path: &str,
    encrypted: bool,
    include_sfs: bool,
) -> Result<attachments::PreparedAttachment, String> {
    let (filename, content_type) = attachments::local_file_info(path)?;
    let plain = tokio::fs::read(path)
        .await
        .map_err(|e| format!("cannot read the attachment {path}: {e}"))?;
    if plain.len() > attachments::MAX_ATTACHMENT_BYTES {
        return Err(format!(
            "the attachment is too large (limit {} MiB)",
            attachments::MAX_ATTACHMENT_BYTES / (1024 * 1024)
        ));
    }
    let (width, height) = if content_type.starts_with("image/") {
        attachments::image_dimensions(&plain, &content_type).unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    let (slot_filename, slot_content_type) =
        upload_slot_metadata(&filename, &content_type, encrypted);
    if !encrypted {
        let url = upload_to_slot(
            client,
            session,
            &slot_filename,
            slot_content_type,
            plain.clone(),
        )
        .await?;
        return Ok(attachments::prepared_attachment(
            &filename,
            &content_type,
            &plain,
            width,
            height,
            &url,
            None,
        ));
    }

    let mut gcm_key = [0u8; 32];
    let mut gcm_iv = [0u8; 12];
    OsRng.fill_bytes(&mut gcm_key);
    OsRng.fill_bytes(&mut gcm_iv);
    let gcm = attachments::encrypt_gcm(&plain, &gcm_key, &gcm_iv)?;
    let gcm_hash = attachments::sha256_b64(&gcm);
    let gcm_url = upload_to_slot(client, session, &slot_filename, slot_content_type, gcm).await?;
    let aesgcm_url = attachments::aesgcm_url_from(&gcm_url, &gcm_key, &gcm_iv)?;

    // OMEMO 0.3 sends only the aesgcm:// URL in the body, so a single GCM
    // upload is enough.
    if !include_sfs {
        return Ok(attachments::prepared_attachment(
            &filename,
            &content_type,
            &plain,
            width,
            height,
            &gcm_url,
            Some(attachments::EncryptionMaterial {
                cipher: attachments::CIPHER_AES256_GCM,
                key: &gcm_key,
                iv: &gcm_iv,
                ciphertext_sha256_b64: &gcm_hash,
                aesgcm_url: &aesgcm_url,
            }),
        ));
    }

    let mut cbc_key = [0u8; 32];
    let mut cbc_iv = [0u8; 16];
    OsRng.fill_bytes(&mut cbc_key);
    OsRng.fill_bytes(&mut cbc_iv);
    let cbc = attachments::encrypt_cbc(&plain, &cbc_key, &cbc_iv)?;
    let cbc_hash = attachments::sha256_b64(&cbc);
    let sfs_url = upload_to_slot(
        client,
        session,
        &slot_filename,
        slot_content_type,
        cbc.clone(),
    )
    .await?;

    Ok(attachments::prepared_attachment(
        &filename,
        &content_type,
        &plain,
        width,
        height,
        &sfs_url,
        Some(attachments::EncryptionMaterial {
            cipher: attachments::CIPHER_AES256_CBC,
            key: &cbc_key,
            iv: &cbc_iv,
            ciphertext_sha256_b64: &cbc_hash,
            aesgcm_url: &aesgcm_url,
        }),
    ))
}

/// SCE content for an outbound message. The body carries the caption, or the
/// attachment URL when there is no caption, so body-only clients see a usable
/// fallback while supporting clients read the file-sharing element.
fn sce_content(body: &str, attachment: Option<&attachments::PreparedAttachment>) -> String {
    let Some(att) = attachment else {
        return attachments::body_xml(body);
    };
    let fallback = if body.trim().is_empty() {
        att.aesgcm_url.as_deref().unwrap_or(&att.url)
    } else {
        body
    };
    let oob = att.aesgcm_url.as_deref().unwrap_or(&att.url);
    format!(
        "{}{}{}",
        attachments::body_xml(fallback),
        att.sfs_xml,
        attachments::oob_xml(oob)
    )
}

fn attachment_payloads(
    attachment: &attachments::PreparedAttachment,
) -> Result<Vec<Element>, String> {
    let sfs = Element::from_str(&attachment.sfs_xml)
        .map_err(|e| format!("cannot build the file-sharing element: {e}"))?;
    let oob_url = attachment.aesgcm_url.as_deref().unwrap_or(&attachment.url);
    let oob = Element::from_str(&attachments::oob_xml(oob_url))
        .map_err(|e| format!("cannot build the OOB element: {e}"))?;
    Ok(vec![sfs, oob])
}

async fn send_plaintext_direct_with(
    client: &mut Client,
    peer: &BareJid,
    body: &str,
    attachment: Option<&attachments::PreparedAttachment>,
) -> Result<(), String> {
    let text = match attachment {
        Some(att) if body.trim().is_empty() => {
            att.aesgcm_url.as_deref().unwrap_or(&att.url).to_owned()
        }
        _ => body.to_owned(),
    };
    let mut message = XmppMessage::chat(Some(Jid::from(peer.clone()))).with_body(Lang::new(), text);
    if let Some(att) = attachment {
        message = message.with_payloads(attachment_payloads(att)?);
    }
    client
        .send_stanza(message.into())
        .await
        .map_err(|e| format!("cannot send the XMPP message: {e}"))?;
    Ok(())
}

async fn send_plaintext_direct(
    client: &mut Client,
    peer: &BareJid,
    body: &str,
) -> Result<(), String> {
    send_plaintext_direct_with(client, peer, body, None).await
}

async fn send_plaintext_room_with(
    client: &mut Client,
    room: &BareJid,
    body: &str,
    attachment: Option<&attachments::PreparedAttachment>,
) -> Result<(), String> {
    let text = match attachment {
        Some(att) if body.trim().is_empty() => {
            att.aesgcm_url.as_deref().unwrap_or(&att.url).to_owned()
        }
        _ => body.to_owned(),
    };
    let mut message =
        XmppMessage::groupchat(Some(Jid::from(room.clone()))).with_body(Lang::new(), text);
    if let Some(att) = attachment {
        message = message.with_payloads(attachment_payloads(att)?);
    }
    client
        .send_stanza(message.into())
        .await
        .map_err(|e| format!("cannot send the room message: {e}"))?;
    Ok(())
}

async fn send_room_plaintext_fallback(
    client: &mut Client,
    session: &mut Session,
    room: &BareJid,
    body: &str,
    allow_plaintext: bool,
    reason: &str,
    attachment_path: Option<&str>,
) -> Result<(), String> {
    if !allow_plaintext {
        return Err(envelope::plaintext_confirmation(reason));
    }
    let prepared = match attachment_path {
        Some(path) => Some(upload_attachment(client, session, path, false, true).await?),
        None => None,
    };
    send_plaintext_room_with(client, room, body, prepared.as_ref()).await
}

fn is_no_device_list(error: &PepError) -> bool {
    error.is_missing_device_list()
}

/// Checks that the sender JID inside an encrypted SCE envelope names the
/// XMPP sender of the stanza. An empty or malformed value is rejected.
fn sce_from_matches(from_jid: &str, expected_bare: &str) -> bool {
    let trimmed = from_jid.trim();
    if trimmed.is_empty() {
        return false;
    }
    match Jid::from_str(trimmed) {
        Ok(jid) => jid
            .to_bare()
            .to_string()
            .eq_ignore_ascii_case(expected_bare.trim()),
        Err(_) => false,
    }
}

/// True when a new device id for `peer` may still be recorded.
fn ensure_device_slot(store: &Store, peer: &str, device: u32) -> Result<(), String> {
    if store
        .trusted_device(peer, device)
        .map_err(|e| format!("cannot read the OMEMO trust state: {e}"))?
        .is_some()
    {
        return Ok(());
    }
    let count = store
        .all_trusted_devices()
        .map_err(|e| format!("cannot read the known OMEMO devices: {e}"))?
        .into_iter()
        .filter(|known| known.bare_jid.eq_ignore_ascii_case(peer))
        .count();
    if count >= MAX_DEVICES_PER_JID {
        return Err(format!(
            "too many OMEMO devices for {peer} (at most {MAX_DEVICES_PER_JID})"
        ));
    }
    Ok(())
}

/// A key exchange from a device that was never seen is accepted only when the
/// sender publishes that device id in its OMEMO device list. This stops
/// strangers from filling the trust store and consuming prekeys with made-up
/// device ids.
async fn verify_kex_device_listed(
    client: &mut Client,
    store: &Store,
    sender_bare: &BareJid,
    sender_str: &str,
    device: u32,
) -> Result<(), String> {
    if store
        .trusted_device(sender_str, device)
        .map_err(|e| format!("cannot read the OMEMO trust state: {e}"))?
        .is_some()
    {
        return Ok(());
    }
    ensure_device_slot(store, sender_str, device)?;
    let list = fetch_device_list(client, Some(sender_bare.clone()))
        .await
        .map_err(|e| format!("cannot fetch the OMEMO device list of {sender_str}: {e}"))?;
    if !list.devices.iter().any(|entry| entry.id == device) {
        return Err(format!(
            "the OMEMO device {sender_str}/{device} is not published in its device list"
        ));
    }
    Ok(())
}

/// OMEMO 0.3 counterpart of [`verify_kex_device_listed`].
async fn verify_old_kex_device_listed(
    client: &mut Client,
    store: &Store,
    sender_bare: &BareJid,
    sender_str: &str,
    device: u32,
) -> Result<(), String> {
    if store
        .trusted_device(sender_str, device)
        .map_err(|e| format!("cannot read the OMEMO trust state: {e}"))?
        .is_some()
    {
        return Ok(());
    }
    ensure_device_slot(store, sender_str, device)?;
    let list = fetch_old_device_list(client, Some(sender_bare.clone()))
        .await
        .map_err(|e| format!("cannot fetch the OMEMO 0.3 device list of {sender_str}: {e}"))?;
    if !list.devices.contains(&device) {
        return Err(format!(
            "the OMEMO 0.3 device {sender_str}/{device} is not published in its device list"
        ));
    }
    Ok(())
}

fn record_outbound_device(
    store: &mut Store,
    peer: &BareJid,
    device: u32,
    ik: &[u8; 32],
) -> Result<(), String> {
    let peer_str = peer.to_string().to_lowercase();
    ensure_device_slot(store, &peer_str, device)?;
    // A new device stays pending until the user accepts it. It is never
    // recorded as trusted on its own.
    let trust = store
        .record_first_seen(&peer_str, device, ik, TrustState::Pending)
        .map_err(|e| format!("cannot record the OMEMO device {peer}/{device}: {e}"))?;
    if trust.state == TrustState::Untrusted {
        return Err(format!("the OMEMO device {peer}/{device} is not trusted"));
    }
    if trust.ik_pub != *ik {
        return Err(format!("the OMEMO identity key of {peer}/{device} changed"));
    }
    Ok(())
}

async fn bootstrap_peer(
    client: &mut Client,
    store: &mut Store,
    peer: &BareJid,
    device: u32,
) -> Result<omemo_pep::KexCarrier, String> {
    let bundle = fetch_bundle(client, Some(peer.clone()), device)
        .await
        .map_err(|e| format!("cannot fetch the bundle of {peer}/{device}: {e}"))?;
    let ik: [u8; 32] = bundle
        .ik
        .as_slice()
        .try_into()
        .map_err(|_| format!("the OMEMO identity key of {peer}/{device} has a wrong length"))?;
    record_outbound_device(store, peer, device, &ik)?;
    let opk_id = bundle
        .prekeys
        .first()
        .ok_or_else(|| format!("{peer}/{device} has no one-time prekeys left"))?
        .id;
    let mut ephemeral_priv = [0u8; 32];
    OsRng.fill_bytes(&mut ephemeral_priv);
    bootstrap_and_save_active(
        store,
        peer.as_str(),
        device,
        &bundle,
        opk_id,
        ephemeral_priv,
        random_priv_provider(32),
    )
    .map_err(|e| format!("cannot start the OMEMO session with {peer}/{device}: {e}"))
}

async fn bootstrap_peer_oldmemo(
    client: &mut Client,
    store: &mut Store,
    peer: &BareJid,
    device: u32,
) -> Result<KexCarrierOld, String> {
    let bundle = fetch_old_bundle(client, Some(peer.clone()), device)
        .await
        .map_err(|e| format!("cannot fetch the OMEMO 0.3 bundle of {peer}/{device}: {e}"))?;
    record_outbound_device(store, peer, device, &bundle.identity_key_ed)?;
    let opk_id = bundle
        .prekeys
        .first()
        .ok_or_else(|| format!("{peer}/{device} has no OMEMO 0.3 one-time prekeys left"))?
        .id;
    let mut ephemeral_priv = [0u8; 32];
    OsRng.fill_bytes(&mut ephemeral_priv);
    bootstrap_and_save_active_oldmemo(
        store,
        peer.as_str(),
        device,
        &bundle,
        opk_id,
        ephemeral_priv,
        random_priv_provider(32),
    )
    .map_err(|e| format!("cannot start the OMEMO 0.3 session with {peer}/{device}: {e}"))
}

fn old_specs<'a>(
    prespecs: &[(u32, Option<KexCarrierOld>)],
    peer_str: &'a str,
    include_kex: bool,
) -> Vec<(PeerSpecOld<'a>, Box<dyn DhPrivProvider>)> {
    prespecs
        .iter()
        .map(|(device, kex)| {
            (
                PeerSpecOld {
                    jid: peer_str,
                    device_id: *device,
                    kex: if include_kex { kex.clone() } else { None },
                },
                random_priv_provider(16),
            )
        })
        .collect()
}

async fn send_direct(
    client: &mut Client,
    session: &mut Session,
    peer: &BareJid,
    body: &str,
    allow_plaintext: bool,
    attachment_path: Option<&str>,
) -> Result<(), String> {
    let peer_str = peer.to_string().to_lowercase();
    let mut reason = format!("{peer} has no OMEMO 2 devices");
    let listed = match fetch_device_list(client, Some(peer.clone())).await {
        Ok(list) => Some(
            list.devices
                .into_iter()
                .map(|device| device.id)
                .collect::<BTreeSet<u32>>(),
        ),
        Err(error) if is_no_device_list(&error) => None,
        Err(error) => {
            return Err(format!(
                "cannot fetch the OMEMO device list of {peer}: {error}"
            ))
        }
    };
    let mut devices = listed.unwrap_or_default();
    devices.remove(&session.own_device_id);
    let had_devices = !devices.is_empty();
    if !devices.is_empty() {
        let mut prespecs: Vec<(u32, Option<KexCarrier>)> = Vec::new();
        for device in devices {
            let mut has_session = session
                .store
                .load_session_snapshot(&peer_str, device)
                .map_err(|e| format!("cannot read the OMEMO session with {peer}/{device}: {e}"))?
                .is_some();
            if has_session
                && session
                    .store
                    .has_legacy_pending_kex(Backend::Twomemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot read the pending OMEMO key exchange with {peer}/{device}: {e}"
                        )
                    })?
            {
                session
                    .store
                    .delete_session(&peer_str, device)
                    .map_err(|e| {
                        format!("cannot reset the OMEMO session with {peer}/{device}: {e}")
                    })?;
                session
                    .store
                    .clear_pending_kex(Backend::Twomemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot clear the pending OMEMO key exchange with {peer}/{device}: {e}"
                        )
                    })?;
                has_session = false;
            }
            if has_session {
                let pending = session
                    .store
                    .load_pending_kex(Backend::Twomemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot read the pending OMEMO key exchange with {peer}/{device}: {e}"
                        )
                    })?
                    .map(|kex| KexCarrier {
                        pk_id: kex.pk_id,
                        spk_id: kex.spk_id,
                        ik: kex.ik,
                        ek: kex.ek,
                    });
                prespecs.push((device, pending));
                continue;
            }
            match bootstrap_peer(client, &mut session.store, peer, device).await {
                Ok(kex) => prespecs.push((device, Some(kex))),
                Err(e) => eprintln!("corvus-xmpp: skipping device {peer}/{device}: {e}"),
            }
        }
        if !prespecs.is_empty() {
            let prepared = match attachment_path {
                Some(path) => Some(upload_attachment(client, session, path, true, true).await?),
                None => None,
            };
            let specs: Vec<(PeerSpec<'_>, Box<dyn DhPrivProvider>)> = prespecs
                .iter()
                .map(|(device, kex)| {
                    (
                        PeerSpec {
                            jid: peer_str.as_str(),
                            device_id: *device,
                            kex: kex.clone(),
                        },
                        random_priv_provider(16),
                    )
                })
                .collect();
            let encrypted = match &prepared {
                Some(att) => {
                    let content = sce_content(body, Some(att));
                    encrypt_to_peers_content(
                        &mut session.store,
                        session.own_device_id,
                        &peer_str,
                        &content,
                        specs,
                    )
                }
                None => encrypt_to_peers(
                    &mut session.store,
                    session.own_device_id,
                    &peer_str,
                    body,
                    specs,
                ),
            }
            .map_err(|e| format!("cannot encrypt for {peer}: {e}"))?;

            return match caps_for_self(&session.store, session.own_device_id) {
                Ok(caps) => send_encrypted_with_caps(client, peer.clone(), &encrypted, &caps)
                    .await
                    .map_err(|e| format!("cannot send the encrypted message to {peer}: {e}")),
                Err(_) => send_encrypted(client, peer.clone(), &encrypted)
                    .await
                    .map_err(|e| format!("cannot send the encrypted message to {peer}: {e}")),
            };
        }
        if had_devices {
            return Err(format!(
                "cannot establish an OMEMO 2 session with {peer}: no device bundle could be fetched"
            ));
        }
        reason = format!("{peer} has no usable OMEMO 2 bundle");
    }

    // Fall back to OMEMO 0.3 for clients that do not support OMEMO 2.
    let old_listed = match fetch_old_device_list(client, Some(peer.clone())).await {
        Ok(list) => Some(list.devices),
        Err(error) if is_no_device_list(&error) => None,
        Err(error) => {
            return Err(format!(
                "cannot fetch the OMEMO 0.3 device list of {peer}: {error}"
            ))
        }
    };
    let mut old_devices: BTreeSet<u32> = old_listed.unwrap_or_default().into_iter().collect();
    old_devices.remove(&session.own_device_id);
    let had_old_devices = !old_devices.is_empty();
    if !old_devices.is_empty() {
        let mut prespecs: Vec<(u32, Option<KexCarrierOld>)> = Vec::new();
        for device in old_devices {
            let mut has_session = session
                .store
                .load_oldmemo_session_snapshot(&peer_str, device)
                .map_err(|e| {
                    format!("cannot read the OMEMO 0.3 session with {peer}/{device}: {e}")
                })?
                .is_some();
            if has_session
                && session
                    .store
                    .has_legacy_pending_kex(Backend::Oldmemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot read the pending OMEMO 0.3 key exchange with {peer}/{device}: {e}"
                        )
                    })?
            {
                session
                    .store
                    .delete_oldmemo_session(&peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot reset the OMEMO 0.3 session with {peer}/{device}: {e}"
                        )
                    })?;
                session
                    .store
                    .clear_pending_kex(Backend::Oldmemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot clear the pending OMEMO 0.3 key exchange with {peer}/{device}: {e}"
                        )
                    })?;
                has_session = false;
            }
            if has_session {
                let pending = session
                    .store
                    .load_pending_kex(Backend::Oldmemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot read the pending OMEMO 0.3 key exchange with {peer}/{device}: {e}"
                        )
                    })?
                    .map(|kex| KexCarrierOld {
                        pk_id: kex.pk_id,
                        spk_id: kex.spk_id,
                        ik_curve: kex.ik,
                        ek: kex.ek,
                    });
                prespecs.push((device, pending));
                continue;
            }
            match bootstrap_peer_oldmemo(client, &mut session.store, peer, device).await {
                Ok(kex) => prespecs.push((device, Some(kex))),
                Err(e) => eprintln!("corvus-xmpp: skipping OMEMO 0.3 device {peer}/{device}: {e}"),
            }
        }
        if !prespecs.is_empty() {
            if let Some(path) = attachment_path {
                let prepared = upload_attachment(client, session, path, true, false).await?;
                if !body.trim().is_empty() {
                    let encrypted = encrypt_to_peers_oldmemo(
                        &mut session.store,
                        session.own_device_id,
                        body,
                        old_specs(&prespecs, &peer_str, true),
                    )
                    .map_err(|e| format!("cannot encrypt for {peer} with OMEMO 0.3: {e}"))?;
                    send_encrypted_old(client, peer.clone(), &encrypted)
                        .await
                        .map_err(|e| format!("cannot send the encrypted message to {peer}: {e}"))?;
                }
                let url_body = prepared.aesgcm_url.as_deref().unwrap_or(&prepared.url);
                let encrypted = encrypt_to_peers_oldmemo(
                    &mut session.store,
                    session.own_device_id,
                    url_body,
                    old_specs(&prespecs, &peer_str, body.trim().is_empty()),
                )
                .map_err(|e| format!("cannot encrypt for {peer} with OMEMO 0.3: {e}"))?;
                return send_encrypted_old(client, peer.clone(), &encrypted)
                    .await
                    .map_err(|e| format!("cannot send the encrypted message to {peer}: {e}"));
            }
            let specs = old_specs(&prespecs, &peer_str, true);
            let encrypted =
                encrypt_to_peers_oldmemo(&mut session.store, session.own_device_id, body, specs)
                    .map_err(|e| format!("cannot encrypt for {peer} with OMEMO 0.3: {e}"))?;
            return send_encrypted_old(client, peer.clone(), &encrypted)
                .await
                .map_err(|e| format!("cannot send the encrypted message to {peer}: {e}"));
        }
        if had_old_devices {
            return Err(format!(
                "cannot establish an OMEMO 0.3 session with {peer}: no device bundle could be fetched"
            ));
        }
        reason = format!("{peer} has no usable OMEMO 0.3 bundle");
    }

    if allow_plaintext {
        if let Some(path) = attachment_path {
            let prepared = upload_attachment(client, session, path, false, true).await?;
            return send_plaintext_direct_with(client, peer, body, Some(&prepared)).await;
        }
        return send_plaintext_direct(client, peer, body).await;
    }
    Err(envelope::plaintext_confirmation(&reason))
}

async fn send_room(
    client: &mut Client,
    session: &mut Session,
    room: &BareJid,
    body: &str,
    allow_plaintext: bool,
    attachment_path: Option<&str>,
) -> Result<(), String> {
    let occupants = {
        let muc = session
            .rooms
            .get(room)
            .ok_or_else(|| format!("not in room {room}"))?;
        muc.refresh_device_lists(client, &mut session.store)
            .await
            .map_err(|e| format!("cannot fetch the OMEMO device lists of {room}: {e}"))?
    };

    let own_device = session.own_device_id;
    let mut targets: Vec<(BareJid, Vec<u32>)> = Vec::new();
    for (jid, devices) in occupants {
        let mut devices: BTreeSet<u32> = devices.into_iter().collect();
        devices.remove(&own_device);
        if !devices.is_empty() && jid != session.own_jid {
            targets.push((jid, devices.into_iter().collect()));
        }
    }
    if targets.is_empty() {
        let reason = format!("no occupant of {room} has OMEMO 2 devices");
        return send_room_plaintext_fallback(
            client,
            session,
            room,
            body,
            allow_plaintext,
            &reason,
            attachment_path,
        )
        .await;
    }

    struct PreSpec {
        peer: String,
        device: u32,
        kex: Option<omemo_pep::KexCarrier>,
    }
    let mut prespecs: Vec<PreSpec> = Vec::new();
    for (jid, devices) in &targets {
        let peer_str = jid.to_string().to_lowercase();
        for &device in devices {
            let mut has_session = session
                .store
                .load_session_snapshot(&peer_str, device)
                .map_err(|e| format!("cannot read the OMEMO session with {jid}/{device}: {e}"))?
                .is_some();
            if has_session
                && session
                    .store
                    .has_legacy_pending_kex(Backend::Twomemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot read the pending OMEMO key exchange with {jid}/{device}: {e}"
                        )
                    })?
            {
                session
                    .store
                    .delete_session(&peer_str, device)
                    .map_err(|e| {
                        format!("cannot reset the OMEMO session with {jid}/{device}: {e}")
                    })?;
                session
                    .store
                    .clear_pending_kex(Backend::Twomemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot clear the pending OMEMO key exchange with {jid}/{device}: {e}"
                        )
                    })?;
                has_session = false;
            }
            if has_session {
                let pending = session
                    .store
                    .load_pending_kex(Backend::Twomemo, &peer_str, device)
                    .map_err(|e| {
                        format!(
                            "cannot read the pending OMEMO key exchange with {jid}/{device}: {e}"
                        )
                    })?
                    .map(|kex| KexCarrier {
                        pk_id: kex.pk_id,
                        spk_id: kex.spk_id,
                        ik: kex.ik,
                        ek: kex.ek,
                    });
                prespecs.push(PreSpec {
                    peer: peer_str.clone(),
                    device,
                    kex: pending,
                });
                continue;
            }
            match bootstrap_peer(client, &mut session.store, jid, device).await {
                Ok(kex) => prespecs.push(PreSpec {
                    peer: peer_str.clone(),
                    device,
                    kex: Some(kex),
                }),
                Err(e) => eprintln!("corvus-xmpp: skipping room device {jid}/{device}: {e}"),
            }
        }
    }
    if prespecs.is_empty() {
        let reason = format!("no occupant of {room} has a usable OMEMO 2 bundle");
        return send_room_plaintext_fallback(
            client,
            session,
            room,
            body,
            allow_plaintext,
            &reason,
            attachment_path,
        )
        .await;
    }

    let prepared = match attachment_path {
        Some(path) => Some(upload_attachment(client, session, path, true, true).await?),
        None => None,
    };
    let room_str = room.to_string().to_lowercase();
    let specs: Vec<(PeerSpec<'_>, Box<dyn DhPrivProvider>)> = prespecs
        .iter()
        .map(|spec| {
            (
                PeerSpec {
                    jid: spec.peer.as_str(),
                    device_id: spec.device,
                    kex: spec.kex.clone(),
                },
                random_priv_provider(16),
            )
        })
        .collect();
    let encrypted = match &prepared {
        Some(att) => {
            let content = sce_content(body, Some(att));
            encrypt_to_peers_content(
                &mut session.store,
                session.own_device_id,
                &room_str,
                &content,
                specs,
            )
        }
        None => encrypt_to_peers(
            &mut session.store,
            session.own_device_id,
            &room_str,
            body,
            specs,
        ),
    }
    .map_err(|e| format!("cannot encrypt for {room}: {e}"))?;

    let muc = session
        .rooms
        .get(room)
        .ok_or_else(|| format!("not in room {room}"))?;
    muc.send_groupchat(client, &encrypted)
        .await
        .map_err(|e| format!("cannot send the room message to {room}: {e}"))
}

async fn handle_send(
    client: &mut Client,
    session: &mut Session,
    params: &Value,
) -> Result<Value, String> {
    if params
        .get("viewOnce")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err("view-once messages are not supported in XMPP chats".into());
    }
    if params
        .get("editTimestamp")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        > 0
    {
        return Err("editing messages is not supported in XMPP chats".into());
    }
    let raw_attachments = params.get("attachments").and_then(Value::as_array);
    let mut attachments: Vec<String> = Vec::new();
    if let Some(items) = raw_attachments {
        for item in items {
            let path = item
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or("attachments must be file paths")?;
            attachments.push(path.to_owned());
        }
    }
    let message = params.get("message").and_then(Value::as_str).unwrap_or("");
    if message.trim().is_empty() && attachments.is_empty() {
        return Err("the message is empty".into());
    }
    let allow_plaintext = params
        .get("allowPlaintext")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(room_raw) = params
        .get("groupId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let room = parse_room(room_raw)?;
        if attachments.is_empty() {
            send_room(client, session, &room, message, allow_plaintext, None).await?;
        } else {
            for (index, path) in attachments.iter().enumerate() {
                let text = if index == 0 { message } else { "" };
                send_room(client, session, &room, text, allow_plaintext, Some(path)).await?;
            }
        }
    } else {
        let raw = recipient_param(params).ok_or("no recipient given")?;
        let raw = raw.strip_prefix("xmpp:").unwrap_or(raw);
        let peer_str = accounts::normalize_contact_jid(raw)?;
        let peer: BareJid = peer_str
            .parse()
            .map_err(|e| format!("not a valid Jabber ID {raw:?}: {e}"))?;
        if attachments.is_empty() {
            send_direct(client, session, &peer, message, allow_plaintext, None).await?;
        } else {
            for (index, path) in attachments.iter().enumerate() {
                let text = if index == 0 { message } else { "" };
                send_direct(client, session, &peer, text, allow_plaintext, Some(path)).await?;
            }
        }
        ensure_contact(client, session, &peer_str).await;
    }
    Ok(json!({"timestamp": envelope::now_ms()}))
}

async fn handle_rpc(
    client: &mut Client,
    session: &mut Session,
    request: protocol::Request,
) -> Result<Value, String> {
    let params = &request.params;
    match request.method.as_str() {
        "send" => handle_send(client, session, params).await,
        "getAttachment" | "downloadAttachment" => handle_get_attachment(session, params).await,
        "deleteAttachment" => handle_delete_attachment(session, params),
        "joinRoom" => join_room(client, session, params).await,
        "createRoom" => create_room(client, session, params).await,
        "leaveRoom" => {
            let raw = param(params, &["roomId", "room"]).ok_or("no room given")?;
            let room = parse_room(raw)?;
            if let Some(muc) = session.rooms.remove(&room) {
                let _ = muc.send_leave(client).await;
                session.room_names.remove(&room);
                session.notify_rooms_changed();
            }
            Ok(json!({}))
        }
        "listPublicRooms" | "listRooms" => list_public_rooms(client, session).await,
        "listGroups" => {
            let mut groups: Vec<Value> = Vec::new();
            for (room, muc) in &session.rooms {
                let room_str = room.to_string().to_lowercase();
                let mut members: Vec<Value> = muc
                    .occupants
                    .values()
                    .map(|occupant| {
                        let real = occupant.real_jid.as_ref().map(|jid| jid.to_string());
                        // Our own occupant is shown by the GUI separately. Use the
                        // bare JID as its key so the GUI recognises and skips it.
                        let is_self = occupant.nick == muc.our_nick
                            || real
                                .as_deref()
                                .is_some_and(|jid| jid.eq_ignore_ascii_case(&session.own_jid_str));
                        let uuid = if is_self {
                            session.own_jid_str.clone()
                        } else {
                            envelope::occupant_key(&room_str, &occupant.nick, real.as_deref())
                        };
                        json!({
                            "number": "",
                            "uuid": uuid,
                            "name": occupant.nick,
                            "isAdmin": false,
                        })
                    })
                    .collect();
                members.sort_by(|a, b| {
                    a["name"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(b["name"].as_str().unwrap_or(""))
                });
                let room_name = session
                    .room_names
                    .get(room)
                    .cloned()
                    .unwrap_or_else(|| room_str.clone());
                groups.push(json!({
                    "id": room_str,
                    "name": room_name,
                    "description": "",
                    "isMember": true,
                    "isBlocked": false,
                    "isArchived": false,
                    "members": members,
                }));
            }
            groups.sort_by(|a, b| {
                a["id"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["id"].as_str().unwrap_or(""))
            });
            Ok(Value::Array(groups))
        }
        "listContacts" => Ok(contacts_json(session)),
        "acceptContact" => {
            let raw = param(params, &["recipient", "jid", "contact"]).ok_or("no contact given")?;
            let raw = raw.strip_prefix("xmpp:").unwrap_or(raw);
            let jid_str = accounts::normalize_contact_jid(raw)?;
            let jid: BareJid = jid_str
                .parse()
                .map_err(|e| format!("not a valid Jabber ID {raw:?}: {e}"))?;
            let key = envelope::direct_key(&jid_str);
            if is_local_service_jid(&jid, &session.own_jid) {
                // A server component is not a chat contact; confirm its
                // presence subscription only and drop any stale request.
                session.pending_requests.remove(&key);
                session.contacts.remove(&key);
                client
                    .send_stanza(
                        Presence::subscribed()
                            .with_to(Jid::from(jid.clone()))
                            .into(),
                    )
                    .await
                    .map_err(|e| format!("cannot accept the contact request from {jid}: {e}"))?;
                session.notify("contactsChanged", json!({}));
                return Ok(json!({}));
            }
            add_roster_item(client, &session.own_jid, &jid_str)
                .await
                .map_err(|e| format!("cannot add the contact {jid} to the roster: {e}"))?;
            session.pending_requests.remove(&key);
            session.contacts.insert(key, jid_str);
            client
                .send_stanza(
                    Presence::subscribed()
                        .with_to(Jid::from(jid.clone()))
                        .into(),
                )
                .await
                .map_err(|e| format!("cannot accept the contact request from {jid}: {e}"))?;
            client
                .send_stanza(Presence::subscribe().with_to(Jid::from(jid)).into())
                .await
                .map_err(|e| format!("cannot subscribe to the contact {raw}: {e}"))?;
            announce_presence(client).await?;
            session.notify("contactsChanged", json!({}));
            Ok(json!({}))
        }
        "declineContact" => {
            let raw = param(params, &["recipient", "jid", "contact"]).ok_or("no contact given")?;
            let raw = raw.strip_prefix("xmpp:").unwrap_or(raw);
            let jid_str = accounts::normalize_contact_jid(raw)?;
            let jid: BareJid = jid_str
                .parse()
                .map_err(|e| format!("not a valid Jabber ID {raw:?}: {e}"))?;
            let key = envelope::direct_key(&jid_str);
            session.pending_requests.remove(&key);
            session.contacts.remove(&key);
            client
                .send_stanza(
                    Presence::new(PresenceType::Unsubscribed)
                        .with_to(Jid::from(jid))
                        .into(),
                )
                .await
                .map_err(|e| format!("cannot decline the contact request from {raw}: {e}"))?;
            session.notify("contactsChanged", json!({}));
            Ok(json!({}))
        }
        "listIdentities" => list_identities(session, params),
        "trust" | "setIdentityTrust" => set_identity_trust(session, params),
        "getContactProfile" => get_contact_profile(client, params).await,
        "getProfile" => {
            let mut profile = json!({
                "name": session.own_jid_str,
                "displayName": session.own_jid_str,
                "account": session.own_jid_str,
            });
            match fetch_own_avatar(client, &session.own_jid).await {
                Ok(Some(bytes)) => {
                    profile["avatar"] =
                        json!(base64::engine::general_purpose::STANDARD.encode(bytes));
                }
                Ok(None) => {}
                Err(e) => eprintln!("corvus-xmpp: cannot read the profile avatar: {e}"),
            }
            Ok(profile)
        }
        "updateProfile" => update_profile(client, session, params).await,
        "getAvatar" => Ok(json!({})),
        other => Err(format!("method {other:?} is not supported in XMPP chats")),
    }
}

const MAX_AVATAR_BYTES: usize = 1024 * 1024;

fn sha1_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn png_dimensions(bytes: &[u8]) -> Result<(u16, u16), String> {
    if bytes.len() < 24 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("the avatar is not a PNG image".into());
    }
    if &bytes[12..16] != b"IHDR" {
        return Err("the PNG image has no header".into());
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 || width > u16::MAX as u32 || height > u16::MAX as u32 {
        return Err("the PNG image has invalid dimensions".into());
    }
    Ok((width as u16, height as u16))
}

fn avatar_metadata(
    bytes: &[u8],
    width: u16,
    height: u16,
) -> Result<(String, AvatarMetadata), String> {
    let hash = sha1_hex(bytes);
    let id: Sha1HexAttribute = hash
        .parse()
        .map_err(|e| format!("cannot format the avatar hash: {e}"))?;
    let metadata = AvatarMetadata {
        infos: vec![AvatarInfo {
            bytes: bytes.len() as u32,
            width: Some(width),
            height: Some(height),
            id,
            type_: "image/png".to_string(),
            url: None,
        }],
    };
    Ok((hash, metadata))
}

async fn publish_avatar_node(
    client: &mut Client,
    own_jid: &BareJid,
    node: &str,
    item_id: Option<String>,
    payload: Element,
) -> Result<(), String> {
    let pubsub = PubSub::Publish {
        publish: Publish {
            node: NodeName(node.to_owned()),
            items: vec![Item {
                id: item_id.map(ItemId),
                publisher: None,
                payload: Some(payload),
            }],
        },
        publish_options: None,
    };
    iq_request(
        client,
        Some(Jid::from(own_jid.clone())),
        IqRequest::Set(Element::from(pubsub)),
    )
    .await
    .map(|_| ())
}

async fn update_profile(
    client: &mut Client,
    session: &Session,
    params: &Value,
) -> Result<Value, String> {
    let remove = params
        .get("removeAvatar")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if remove {
        let metadata = AvatarMetadata { infos: vec![] };
        publish_avatar_node(
            client,
            &session.own_jid,
            ns::AVATAR_METADATA,
            None,
            metadata.into(),
        )
        .await?;
        return Ok(json!({}));
    }
    let path =
        param(params, &["avatar"]).ok_or("only the avatar can be changed in the XMPP profile")?;
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| format!("cannot read the avatar image {path:?}: {e}"))?;
    if bytes.is_empty() {
        return Err("the avatar image is empty".into());
    }
    if bytes.len() > MAX_AVATAR_BYTES {
        return Err("the avatar image is too large (maximum 1 MiB)".into());
    }
    let (width, height) = png_dimensions(&bytes)?;
    let (hash, metadata) = avatar_metadata(&bytes, width, height)?;
    let data = AvatarData { data: bytes };
    publish_avatar_node(
        client,
        &session.own_jid,
        ns::AVATAR_DATA,
        Some(hash.clone()),
        data.into(),
    )
    .await?;
    publish_avatar_node(
        client,
        &session.own_jid,
        ns::AVATAR_METADATA,
        Some(hash),
        metadata.into(),
    )
    .await?;
    Ok(json!({}))
}

async fn fetch_pep_items(
    client: &mut Client,
    own_jid: &BareJid,
    request: PubSub,
) -> Result<Items, String> {
    let payload = iq_request(
        client,
        Some(Jid::from(own_jid.clone())),
        IqRequest::Get(Element::from(request)),
    )
    .await?
    .ok_or("the server sent an empty answer")?;
    match PubSub::try_from(payload).map_err(|e| format!("cannot read the pubsub answer: {e:?}"))? {
        PubSub::Items(items) => Ok(items),
        _ => Err("the server sent an unexpected pubsub answer".into()),
    }
}

async fn fetch_pep_avatar(
    client: &mut Client,
    own_jid: &BareJid,
) -> Result<Option<Vec<u8>>, String> {
    let metadata_items = fetch_pep_items(
        client,
        own_jid,
        PubSub::Items(Items {
            max_items: Some(1),
            node: NodeName(ns::AVATAR_METADATA.to_owned()),
            subid: None,
            items: vec![],
        }),
    )
    .await?;
    let mut chosen: Option<String> = None;
    let mut fallback: Option<String> = None;
    for item in metadata_items.items.iter().rev() {
        let Some(payload) = item.payload.as_ref() else {
            continue;
        };
        let Ok(metadata) = AvatarMetadata::try_from(payload.clone()) else {
            continue;
        };
        for info in metadata.infos {
            if info.url.is_some() {
                continue;
            }
            let id = info.id.to_hex();
            if info.type_ == "image/png" {
                chosen = Some(id);
                break;
            }
            if fallback.is_none() {
                fallback = Some(id);
            }
        }
        if chosen.is_some() {
            break;
        }
    }
    let Some(id) = chosen.or(fallback) else {
        return Ok(None);
    };
    let data_items = fetch_pep_items(
        client,
        own_jid,
        PubSub::Items(Items {
            max_items: None,
            node: NodeName(ns::AVATAR_DATA.to_owned()),
            subid: None,
            items: vec![Item {
                id: Some(ItemId(id.clone())),
                publisher: None,
                payload: None,
            }],
        }),
    )
    .await?;
    let Some(item) = data_items.items.first() else {
        return Ok(None);
    };
    let Some(payload) = item.payload.as_ref() else {
        return Ok(None);
    };
    let data = AvatarData::try_from(payload.clone())
        .map_err(|e| format!("cannot read the avatar data: {e:?}"))?;
    if sha1_hex(&data.data) != id {
        return Err("the avatar data does not match its hash".into());
    }
    Ok(Some(data.data))
}

async fn fetch_vcard(client: &mut Client, jid: &BareJid) -> Result<Option<VCard>, String> {
    let query = Element::from_str("<vCard xmlns='vcard-temp'/>")
        .map_err(|e| format!("cannot build the vCard query: {e}"))?;
    let Some(payload) =
        iq_request(client, Some(Jid::from(jid.clone())), IqRequest::Get(query)).await?
    else {
        return Ok(None);
    };
    let vcard = VCard::try_from(payload).map_err(|e| format!("cannot read the vCard: {e}"))?;
    Ok(Some(vcard))
}

async fn fetch_vcard_avatar(
    client: &mut Client,
    own_jid: &BareJid,
) -> Result<Option<Vec<u8>>, String> {
    let Some(vcard) = fetch_vcard(client, own_jid).await? else {
        return Ok(None);
    };
    Ok(vcard
        .photo
        .map(|photo| photo.binval.data)
        .filter(|data| !data.is_empty()))
}

/// Reads a contact's vCard-temp profile. The vCard fields become the neutral
/// keys Corvus shows in the profile card; missing fields stay empty.
fn vcard_text(payloads: &[Element], name: &str) -> Option<String> {
    payloads
        .iter()
        .find(|element| element.name().eq_ignore_ascii_case(name))
        .map(|element| element.text().trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn vcard_child_text(parent: &Element, name: &str) -> Option<String> {
    parent
        .children()
        .find(|child| child.name().eq_ignore_ascii_case(name))
        .map(|child| child.text().trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn vcard_profile_json(jid: &BareJid, vcard: Option<&VCard>) -> Value {
    let mut name = String::new();
    let mut about = String::new();
    if let Some(vcard) = vcard {
        let payloads = &vcard.payloads;
        name = vcard_text(payloads, "FN").unwrap_or_default();
        let nickname = vcard_text(payloads, "NICKNAME").unwrap_or_default();
        if name.is_empty() {
            if let Some(structured) = payloads
                .iter()
                .find(|element| element.name().eq_ignore_ascii_case("N"))
            {
                let given = vcard_child_text(structured, "GIVEN").unwrap_or_default();
                let family = vcard_child_text(structured, "FAMILY").unwrap_or_default();
                name = [given, family]
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
            }
        }
        if name.is_empty() {
            name = nickname;
        }
        about = vcard_text(payloads, "NOTE")
            .or_else(|| vcard_text(payloads, "DESC"))
            .unwrap_or_default();
    }
    let jid_text = jid.to_string().to_lowercase();
    let username = jid_text
        .split_once('@')
        .map(|(local, _)| local.to_owned())
        .unwrap_or_default();
    json!({
        "name": name,
        "username": username,
        "address": jid_text,
        "about": about,
    })
}

async fn get_contact_profile(client: &mut Client, params: &Value) -> Result<Value, String> {
    let raw = param(params, &["recipient", "contact", "jid"]).ok_or("no recipient given")?;
    let raw = raw.trim();
    let raw = raw.strip_prefix("xmpp:").unwrap_or(raw);
    let jid_str = accounts::normalize_contact_jid(raw)?;
    let jid: BareJid = jid_str
        .parse()
        .map_err(|e| format!("not a valid Jabber ID {raw:?}: {e}"))?;
    let vcard = fetch_vcard(client, &jid).await?;
    Ok(vcard_profile_json(&jid, vcard.as_ref()))
}

async fn fetch_own_avatar(
    client: &mut Client,
    own_jid: &BareJid,
) -> Result<Option<Vec<u8>>, String> {
    match fetch_pep_avatar(client, own_jid).await {
        Ok(a) => Ok(a),
        Err(e) => {
            eprintln!("corvus-xmpp: cannot read the PEP avatar: {e}");
            fetch_vcard_avatar(client, own_jid).await
        }
    }
}

async fn handle_get_attachment(session: &Session, params: &Value) -> Result<Value, String> {
    let id = param(params, &["id", "attachmentId"])
        .ok_or("no attachment id")?
        .to_owned();
    let account = session.account.clone();
    let bytes = tokio::task::spawn_blocking(move || attachments::load_attachment(&account, &id))
        .await
        .map_err(|e| format!("the attachment download failed: {e}"))??;
    Ok(json!({
        "data": base64::engine::general_purpose::STANDARD.encode(bytes)
    }))
}

fn handle_delete_attachment(session: &Session, params: &Value) -> Result<Value, String> {
    let id = param(params, &["id", "attachmentId"]).ok_or("no attachment id")?;
    attachments::delete_attachment(&session.account, id)?;
    Ok(json!({}))
}

fn plaintext_body(message: &XmppMessage) -> Option<String> {
    message
        .get_best_body(Vec::new())
        .map(|(_, body)| body.clone())
}

fn plaintext_content_xml(message: &XmppMessage) -> String {
    let body = plaintext_body(message).unwrap_or_default();
    let mut content = attachments::body_xml(&body);
    for payload in &message.payloads {
        content.push_str(&String::from(payload));
    }
    content
}

async fn decrypt_oldmemo(
    client: &mut Client,
    session: &mut Session,
    encrypted: &OldEncrypted,
    sender: &BareJid,
    sender_str: &str,
) -> Result<String, String> {
    let sender_device = encrypted.sid;
    let kind = inbound_kind_oldmemo(encrypted, session.own_device_id)
        .map_err(|e| format!("cannot classify an OMEMO 0.3 message: {e}"))?;
    let was_kex = matches!(kind, InboundOldKind::Kex);
    if was_kex {
        verify_old_kex_device_listed(client, &session.store, sender, sender_str, sender_device)
            .await?;
    }
    let bytes = match kind {
        InboundOldKind::Kex => {
            let bundle = fetch_old_bundle(client, Some(sender.clone()), sender_device)
                .await
                .map_err(|e| {
                    format!(
                        "cannot fetch the OMEMO 0.3 identity key of {sender}/{sender_device}: {e}"
                    )
                })?;
            receive_first_message_oldmemo(
                &mut session.store,
                encrypted,
                session.own_device_id,
                sender_str,
                sender_device,
                bundle.identity_key_ed,
                TrustPolicy::Manual,
                random_priv_provider(16),
            )
        }
        InboundOldKind::Follow => receive_followup_oldmemo(
            &mut session.store,
            encrypted,
            session.own_device_id,
            sender_str,
            sender_device,
            random_priv_provider(16),
        ),
    }
    .map_err(|e| {
        format!("cannot decrypt an OMEMO 0.3 message from {sender}/{sender_device}: {e}")
    })?;
    let _ = replenish_opks(&mut session.store, REPLENISH_TARGET, &mut OsRng);
    if was_kex {
        republish_bundles(client, &session.store, session.own_device_id).await;
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("the OMEMO 0.3 message from {sender} is not UTF-8: {e}"))
}

fn locate_our_key<'a>(
    encrypted: &'a Encrypted,
    our_jid: &str,
    our_device_id: u32,
) -> Result<&'a omemo_pep::Key, String> {
    encrypted
        .keys
        .iter()
        .find(|group| group.jid == our_jid)
        .and_then(|group| group.keys.iter().find(|key| key.rid == our_device_id))
        .ok_or_else(|| format!("the OMEMO message has no key for {our_jid}/{our_device_id}"))
}

/// Decrypt a key-only OMEMO 2 session bootstrap (no `<payload>`).
///
/// QXmpp/Kaidan sends such a stanza when it builds a new session with us,
/// before it sends any user message. The key entry carries an
/// `OMEMOKeyExchange`; we must still create and save the session and consume
/// the one-time prekey, or every following message fails with
/// `SessionMissing`.
fn receive_key_only_kex(
    store: &mut Store,
    encrypted: &Encrypted,
    our_jid: &str,
    our_device_id: u32,
    sender_jid: &str,
    sender_device_id: u32,
    priv_provider: Box<dyn DhPrivProvider>,
) -> Result<(), String> {
    let key = locate_our_key(encrypted, our_jid, our_device_id)?;
    if !key.kex {
        return Err("the OMEMO key is not a key exchange".into());
    }
    ensure_device_slot(store, sender_jid, sender_device_id)?;
    let (pk_id, spk_id, peer_ik_ed, peer_ek, auth_bytes) =
        omemo_twomemo::parse_key_exchange(&key.data)
            .map_err(|e| format!("cannot parse the OMEMO key exchange: {e}"))?;
    let trust = store
        .record_first_seen(
            sender_jid,
            sender_device_id,
            &peer_ik_ed,
            TrustState::Pending,
        )
        .map_err(|e| format!("cannot record the OMEMO device: {e}"))?;
    if trust.state == TrustState::Untrusted {
        return Err(format!(
            "the OMEMO device {sender_jid}/{sender_device_id} is not trusted"
        ));
    }
    if trust.ik_pub != peer_ik_ed {
        return Err(format!(
            "the OMEMO identity key of {sender_jid}/{sender_device_id} changed"
        ));
    }
    let spk_pub = store
        .get_spk(spk_id)
        .map_err(|e| format!("cannot read the OMEMO signed prekey: {e}"))?
        .ok_or_else(|| format!("the OMEMO signed prekey {spk_id} is missing"))?
        .pub_key;
    let opk_pub = store
        .get_opk(pk_id)
        .map_err(|e| format!("cannot read the OMEMO prekey: {e}"))?
        .ok_or_else(|| format!("the OMEMO prekey {pk_id} is missing"))?
        .pub_key;
    let own_state = x3dh_state_from_store(store)
        .map_err(|e| format!("cannot read the local OMEMO state: {e}"))?;
    let header = omemo_x3dh::Header {
        identity_key: peer_ik_ed,
        ephemeral_key: peer_ek,
        signed_pre_key: spk_pub,
        pre_key: Some(opk_pub),
    };
    let (agreement, spk_pair) =
        omemo_x3dh::get_shared_secret_passive(&own_state, &header, &[], true)
            .map_err(|e| format!("cannot run the OMEMO key exchange: {e}"))?;
    let alice_first_pub = omemo_twomemo::peek_dh_pub(&auth_bytes)
        .map_err(|e| format!("cannot read the OMEMO ratchet key: {e}"))?;
    let mut session = omemo_twomemo::TwomemoSession::create_passive(
        agreement.associated_data,
        agreement.shared_secret.to_vec(),
        spk_pair.priv_key,
        alice_first_pub,
        priv_provider,
    )
    .map_err(|e| format!("cannot create the OMEMO session: {e}"))?;
    session
        .decrypt_message(&auth_bytes)
        .map_err(|e| format!("cannot decrypt the OMEMO key exchange: {e}"))?;
    store
        .commit_first_inbound(sender_jid, sender_device_id, pk_id, &session)
        .map_err(|e| format!("cannot save the OMEMO session: {e}"))?;
    Ok(())
}

/// Advance an existing OMEMO 2 session with a key-only message (no `<payload>`).
///
/// QXmpp/Kaidan sends these as session completion acknowledgements and
/// heartbeats. They carry no user content, but they advance the ratchet.
fn receive_key_only_followup(
    store: &mut Store,
    encrypted: &Encrypted,
    our_jid: &str,
    our_device_id: u32,
    sender_jid: &str,
    sender_device_id: u32,
    priv_provider: Box<dyn DhPrivProvider>,
) -> Result<(), String> {
    let key = locate_our_key(encrypted, our_jid, our_device_id)?;
    if key.kex {
        return Err("the OMEMO key is a key exchange".into());
    }
    if let Some(device) = store
        .trusted_device(sender_jid, sender_device_id)
        .map_err(|e| format!("cannot read the OMEMO trust state: {e}"))?
    {
        if device.state == TrustState::Untrusted {
            return Err(format!(
                "the OMEMO device {sender_jid}/{sender_device_id} is not trusted"
            ));
        }
    }
    let Some(snapshot) = store
        .load_session_snapshot(sender_jid, sender_device_id)
        .map_err(|e| format!("cannot read the OMEMO session: {e}"))?
    else {
        // A key-only message for an unknown session carries no content.
        return Ok(());
    };
    let mut session = omemo_twomemo::TwomemoSession::from_snapshot(snapshot, priv_provider);
    session
        .decrypt_message(&key.data)
        .map_err(|e| format!("cannot decrypt the key-only OMEMO message: {e}"))?;
    store
        .save_session(sender_jid, sender_device_id, &session)
        .map_err(|e| format!("cannot save the OMEMO session: {e}"))?;
    store
        .clear_pending_kex(Backend::Twomemo, sender_jid, sender_device_id)
        .map_err(|e| format!("cannot clear the pending OMEMO key exchange: {e}"))?;
    Ok(())
}

fn is_ignored_message_type(message: &XmppMessage) -> bool {
    matches!(message.type_, MessageType::Error | MessageType::Headline)
}

async fn handle_message(
    client: &mut Client,
    session: &mut Session,
    message: XmppMessage,
) -> Result<(), String> {
    let is_groupchat = matches!(message.type_, MessageType::Groupchat);
    if is_ignored_message_type(&message) {
        return Ok(());
    }
    let from = message
        .from
        .clone()
        .ok_or_else(|| "message has no sender".to_string())?;
    // Event notifications from server components (for example the pubsub
    // service) are not chat messages and must not create message requests.
    if !is_groupchat && is_local_service_jid(&from.to_bare(), &session.own_jid) {
        return Ok(());
    }
    if is_groupchat {
        handle_room_message(client, session, &message, &from).await
    } else {
        handle_direct_message(client, session, &message, &from).await
    }
}

/// Sends one empty OMEMO 2 message (no `<payload>`) to acknowledge a key
/// exchange. The peer clears its pending key exchange when it decrypts this,
/// so the next message is a normal follow-up instead of a repeated key
/// exchange that would reference an already consumed one-time prekey.
async fn send_key_only_followup(
    client: &mut Client,
    store: &mut Store,
    own_device_id: u32,
    peer: &BareJid,
    device: u32,
) -> Result<(), String> {
    let peer_str = peer.to_string().to_lowercase();
    let mut encrypted = encrypt_to_peers(
        store,
        own_device_id,
        &peer_str,
        "",
        vec![(
            PeerSpec {
                jid: peer_str.as_str(),
                device_id: device,
                kex: None,
            },
            random_priv_provider(16),
        )],
    )
    .map_err(|e| format!("cannot encrypt the OMEMO key exchange reply: {e}"))?;
    encrypted.payload = None;
    match caps_for_self(store, own_device_id) {
        Ok(caps) => send_encrypted_with_caps(client, peer.clone(), &encrypted, &caps).await,
        Err(_) => send_encrypted(client, peer.clone(), &encrypted).await,
    }
    .map_err(|e| format!("cannot send the OMEMO key exchange reply: {e}"))
}

async fn handle_direct_message(
    client: &mut Client,
    session: &mut Session,
    message: &XmppMessage,
    from: &Jid,
) -> Result<(), String> {
    let sender_bare = from.to_bare();
    if sender_bare == session.own_jid {
        return Ok(());
    }
    let sender_str = sender_bare.to_string().to_lowercase();

    match parse_encrypted_message(message) {
        Ok(Some((_, EncryptedAny::Twomemo(encrypted)))) => {
            let sender_device = encrypted.sid;
            let kind = inbound_kind(&encrypted, &session.own_jid_str, session.own_device_id)
                .map_err(|e| format!("cannot classify an OMEMO message from {sender_bare}: {e}"))?;
            let was_kex = matches!(kind, InboundKind::Kex);
            if was_kex {
                verify_kex_device_listed(
                    client,
                    &session.store,
                    &sender_bare,
                    &sender_str,
                    sender_device,
                )
                .await?;
            }
            let has_payload = encrypted.payload.is_some();
            let recovered = match (kind, has_payload) {
                (InboundKind::Kex, true) => {
                    let first = receive_first_message(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &session.own_jid_str,
                        &sender_str,
                        sender_device,
                        TrustPolicy::Manual,
                        random_priv_provider(16),
                    );
                    match first {
                        Ok(recovered) => Some(recovered),
                        Err(first_error) => {
                            let has_session = session
                                .store
                                .load_session_snapshot(&sender_str, sender_device)
                                .map_err(|e| {
                                    format!(
                                        "cannot read the OMEMO session with {sender_bare}/{sender_device}: {e}"
                                    )
                                })?
                                .is_some();
                            if !has_session {
                                return Err(format!(
                                    "cannot decrypt an OMEMO message from {sender_bare}/{sender_device}: {first_error}"
                                ));
                            }
                            Some(receive_repeated_kex_followup(
                                &mut session.store,
                                &encrypted,
                                &session.own_jid_str,
                                session.own_device_id,
                                &session.own_jid_str,
                                &sender_str,
                                sender_device,
                                random_priv_provider(16),
                            )
                            .map_err(|e| {
                                format!(
                                    "cannot decrypt an OMEMO message from {sender_bare}/{sender_device}: {e}"
                                )
                            })?)
                        }
                    }
                }
                (InboundKind::Follow, true) => Some(
                    receive_followup(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &session.own_jid_str,
                        &sender_str,
                        sender_device,
                        random_priv_provider(16),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot decrypt an OMEMO message from {sender_bare}/{sender_device}: {e}"
                        )
                    })?,
                ),
                (InboundKind::Kex, false) => {
                    receive_key_only_kex(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &sender_str,
                        sender_device,
                        random_priv_provider(16),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot process an OMEMO key exchange from {sender_bare}/{sender_device}: {e}"
                        )
                    })?;
                    None
                }
                (InboundKind::Follow, false) => {
                    receive_key_only_followup(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &sender_str,
                        sender_device,
                        random_priv_provider(16),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot process a key-only OMEMO message from {sender_bare}/{sender_device}: {e}"
                        )
                    })?;
                    None
                }
            };
            let _ = replenish_opks(&mut session.store, REPLENISH_TARGET, &mut OsRng);
            if was_kex {
                republish_bundles(client, &session.store, session.own_device_id).await;
            }
            if let Some(recovered) = &recovered {
                if !sce_from_matches(&recovered.from_jid, &sender_str) {
                    return Err(format!(
                        "the OMEMO envelope from {sender_str} names a different sender"
                    ));
                }
            }
            if was_kex {
                if let Err(e) = send_key_only_followup(
                    client,
                    &mut session.store,
                    session.own_device_id,
                    &sender_bare,
                    sender_device,
                )
                .await
                {
                    eprintln!("corvus-xmpp: {e}");
                }
            }
            let Some(recovered) = recovered else {
                return Ok(());
            };
            let ts = envelope::timestamp_or_now(Some(&recovered.timestamp));
            record_incoming_sender(session, &sender_str);
            session.notify_content(
                None,
                sender_str.clone(),
                envelope::direct_key(&sender_str),
                &recovered.content,
                ts,
                true,
            );
            Ok(())
        }
        Ok(Some((_, EncryptedAny::Oldmemo(encrypted)))) => {
            let body =
                decrypt_oldmemo(client, session, &encrypted, &sender_bare, &sender_str).await?;
            if body.is_empty() {
                return Ok(());
            }
            record_incoming_sender(session, &sender_str);
            let content = attachments::body_xml(&body);
            session.notify_content(
                None,
                sender_str.clone(),
                envelope::direct_key(&sender_str),
                &content,
                envelope::now_ms(),
                true,
            );
            Ok(())
        }
        Ok(None) => {
            let content = plaintext_content_xml(message);
            record_incoming_sender(session, &sender_str);
            session.notify_content(
                None,
                sender_str.clone(),
                envelope::direct_key(&sender_str),
                &content,
                envelope::now_ms(),
                false,
            );
            Ok(())
        }
        Err(e) => Err(format!(
            "cannot parse an OMEMO message from {sender_bare}: {e}"
        )),
    }
}

async fn handle_room_message(
    client: &mut Client,
    session: &mut Session,
    message: &XmppMessage,
    from: &Jid,
) -> Result<(), String> {
    let from_full = from
        .try_as_full()
        .map_err(|_| "groupchat message has no nick in its sender".to_string())?;
    let room_bare = from_full.to_bare();
    let nick = from_full.resource().to_string();
    let room_str = room_bare.to_string().to_lowercase();

    let (real_jid, our_nick) = {
        let muc = session
            .rooms
            .get(&room_bare)
            .ok_or_else(|| format!("groupchat message from unknown room {room_bare}"))?;
        (
            muc.resolve_sender_real_jid(from_full).cloned(),
            muc.our_nick.clone(),
        )
    };
    // Skip the room echo of our own messages. In non-anonymous rooms the real
    // JID matches; in anonymous rooms the nick does.
    if real_jid.as_ref() == Some(&session.own_jid) || (real_jid.is_none() && nick == our_nick) {
        return Ok(());
    }
    let real_str = real_jid.as_ref().map(|jid| jid.to_string().to_lowercase());
    let sender_key = envelope::occupant_key(&room_str, &nick, real_str.as_deref());
    let room_name = session
        .room_names
        .get(&room_bare)
        .cloned()
        .unwrap_or_else(|| room_str.clone());

    match parse_encrypted_message(message) {
        Ok(Some((_, EncryptedAny::Twomemo(encrypted)))) => {
            let real_bare = real_jid.ok_or_else(|| {
                format!(
                    "cannot decrypt an OMEMO message in anonymous room {room_bare}: the real JID of {nick} is unknown"
                )
            })?;
            let real_str = real_bare.to_string().to_lowercase();
            let sender_device = encrypted.sid;
            let kind = inbound_kind(&encrypted, &session.own_jid_str, session.own_device_id)
                .map_err(|e| format!("cannot classify an OMEMO room message from {nick}: {e}"))?;
            let was_kex = matches!(kind, InboundKind::Kex);
            if was_kex {
                verify_kex_device_listed(
                    client,
                    &session.store,
                    &real_bare,
                    &real_str,
                    sender_device,
                )
                .await?;
            }
            let has_payload = encrypted.payload.is_some();
            let recovered = match (kind, has_payload) {
                (InboundKind::Kex, true) => Some(
                    receive_first_message(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &room_str,
                        &real_str,
                        sender_device,
                        TrustPolicy::Manual,
                        random_priv_provider(16),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot decrypt an OMEMO room message from {nick}/{sender_device}: {e}"
                        )
                    })?,
                ),
                (InboundKind::Follow, true) => Some(
                    receive_followup(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &room_str,
                        &real_str,
                        sender_device,
                        random_priv_provider(16),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot decrypt an OMEMO room message from {nick}/{sender_device}: {e}"
                        )
                    })?,
                ),
                (InboundKind::Kex, false) => {
                    receive_key_only_kex(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &real_str,
                        sender_device,
                        random_priv_provider(16),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot process an OMEMO room key exchange from {nick}/{sender_device}: {e}"
                        )
                    })?;
                    None
                }
                (InboundKind::Follow, false) => {
                    receive_key_only_followup(
                        &mut session.store,
                        &encrypted,
                        &session.own_jid_str,
                        session.own_device_id,
                        &real_str,
                        sender_device,
                        random_priv_provider(16),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot process a key-only OMEMO room message from {nick}/{sender_device}: {e}"
                        )
                    })?;
                    None
                }
            };
            let _ = replenish_opks(&mut session.store, REPLENISH_TARGET, &mut OsRng);
            if was_kex {
                republish_bundles(client, &session.store, session.own_device_id).await;
            }
            let Some(recovered) = recovered else {
                return Ok(());
            };
            if !sce_from_matches(&recovered.from_jid, &real_str) {
                return Err(format!(
                    "the OMEMO room envelope from {nick} names a different sender"
                ));
            }
            let ts = envelope::timestamp_or_now(Some(&recovered.timestamp));
            session.notify_content(
                Some(envelope::Group {
                    id: room_str.clone(),
                    name: room_name.clone(),
                }),
                nick,
                sender_key,
                &recovered.content,
                ts,
                true,
            );
            Ok(())
        }
        Ok(Some((_, EncryptedAny::Oldmemo(encrypted)))) => {
            let real_bare = real_jid.ok_or_else(|| {
                format!(
                    "cannot decrypt an OMEMO 0.3 message in anonymous room {room_bare}: the real JID of {nick} is unknown"
                )
            })?;
            let real_str = real_bare.to_string().to_lowercase();
            let body = decrypt_oldmemo(client, session, &encrypted, &real_bare, &real_str).await?;
            if body.is_empty() {
                return Ok(());
            }
            let content = attachments::body_xml(&body);
            session.notify_content(
                Some(envelope::Group {
                    id: room_str.clone(),
                    name: room_name.clone(),
                }),
                nick,
                sender_key,
                &content,
                envelope::now_ms(),
                true,
            );
            Ok(())
        }
        Ok(None) => {
            let known = session
                .rooms
                .get(&room_bare)
                .map(|room| {
                    room.occupants
                        .values()
                        .any(|occupant| occupant.nick == nick)
                })
                .unwrap_or(false);
            if !known {
                return Err(format!(
                    "groupchat message in {room_bare} from unknown occupant {nick}"
                ));
            }
            let content = plaintext_content_xml(message);
            session.notify_content(
                Some(envelope::Group {
                    id: room_str.clone(),
                    name: room_name.clone(),
                }),
                nick,
                sender_key,
                &content,
                envelope::now_ms(),
                false,
            );
            Ok(())
        }
        Err(e) => Err(format!(
            "cannot parse an OMEMO room message from {nick}: {e}"
        )),
    }
}

// A message from an unknown sender must not silently turn into a visible
// contact. It is stored as a pending request and the client decides.
fn record_incoming_sender(session: &mut Session, sender_str: &str) {
    let key = envelope::direct_key(sender_str);
    if session.contacts.contains_key(&key) || session.pending_requests.contains_key(&key) {
        return;
    }
    session.pending_requests.insert(key, sender_str.to_owned());
    session.notify("contactsChanged", json!({}));
}

fn list_identities(session: &Session, params: &Value) -> Result<Value, String> {
    let filter = param(params, &["number", "recipient", "jid"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|raw| {
            let raw = raw.strip_prefix("xmpp:").unwrap_or(raw);
            raw.split('/').next().unwrap_or(raw).to_ascii_lowercase()
        });
    let devices = session
        .store
        .all_trusted_devices()
        .map_err(|e| format!("cannot read the known identities: {e}"))?;
    let mut result = Vec::new();
    for device in devices {
        let jid = device.bare_jid.to_ascii_lowercase();
        if let Some(filter) = &filter {
            if filter != &jid {
                continue;
            }
        }
        let trust = match device.state {
            TrustState::Untrusted => "UNTRUSTED",
            TrustState::Trusted | TrustState::Pending => "TRUSTED_UNVERIFIED",
        };
        result.push(json!({
            "number": jid,
            "uuid": format!("xmpp:{jid}"),
            "fingerprint": hex::encode(device.ik_pub),
            "safetyNumber": "",
            "scannableSafetyNumber": "",
            "trustLevel": trust,
            "addedTimestamp": device.first_seen_at.saturating_mul(1000),
            "deviceId": device.device_id,
        }));
    }
    Ok(Value::Array(result))
}

/// Marks the known OMEMO device(s) of one recipient as trusted or untrusted.
/// New devices start in `Pending` and never become `Trusted` on their own.
fn set_identity_trust(session: &mut Session, params: &Value) -> Result<Value, String> {
    let raw =
        param(params, &["recipient", "number", "jid", "contact"]).ok_or("no recipient given")?;
    let raw = raw.strip_prefix("xmpp:").unwrap_or(raw);
    let jid = accounts::normalize_contact_jid(raw)?;
    let device_filter = match params.get("deviceId") {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => Some(
            number
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or("deviceId must be an unsigned 32-bit number")?,
        ),
        Some(Value::String(text)) => Some(
            text.trim()
                .parse::<u32>()
                .map_err(|_| "deviceId must be an unsigned 32-bit number")?,
        ),
        Some(_) => return Err("deviceId must be an unsigned 32-bit number".into()),
    };
    let fingerprint = param(params, &["fingerprint"]).map(|value| {
        value
            .trim()
            .strip_prefix("0x")
            .unwrap_or(value.trim())
            .to_ascii_lowercase()
    });
    let untrusted = params
        .get("untrusted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let trust_all = params
        .get("trustAllKnownKeys")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let level = param(params, &["trustLevel"]).map(|value| value.to_ascii_uppercase());
    let state = if untrusted || level.as_deref() == Some("UNTRUSTED") {
        TrustState::Untrusted
    } else if trust_all
        || matches!(
            level.as_deref(),
            Some("TRUSTED" | "TRUSTED_UNVERIFIED" | "TRUSTED_VERIFIED")
        )
    {
        TrustState::Trusted
    } else {
        return Err(
            "trust needs trustLevel (TRUSTED_UNVERIFIED or UNTRUSTED) or trustAllKnownKeys".into(),
        );
    };
    let devices = session
        .store
        .all_trusted_devices()
        .map_err(|e| format!("cannot read the known identities: {e}"))?;
    let matching: Vec<_> = devices
        .into_iter()
        .filter(|device| device.bare_jid.eq_ignore_ascii_case(&jid))
        .filter(|device| device_filter.is_none_or(|id| device.device_id == id))
        .filter(|device| {
            fingerprint
                .as_deref()
                .is_none_or(|fp| hex::encode(device.ik_pub).eq_ignore_ascii_case(fp))
        })
        .collect();
    if matching.is_empty() {
        return Err(format!("no known OMEMO device matches {jid}"));
    }
    let mut updated = 0usize;
    for device in matching {
        if session
            .store
            .set_trust(&device.bare_jid, device.device_id, state)
            .map_err(|e| format!("cannot store the OMEMO trust state: {e}"))?
        {
            updated += 1;
        }
    }
    if updated == 0 {
        return Err(format!("no known OMEMO device matches {jid}"));
    }
    Ok(json!({}))
}

fn contacts_json(session: &Session) -> Value {
    let mut contacts: Vec<(String, String, bool)> = Vec::new();
    for (key, name) in &session.contacts {
        if session.pending_requests.contains_key(key) {
            continue;
        }
        contacts.push((key.clone(), name.clone(), false));
    }
    for (key, name) in &session.pending_requests {
        contacts.push((key.clone(), name.clone(), true));
    }
    contacts.sort();
    Value::Array(
        contacts
            .into_iter()
            .map(|(uuid, name, hidden)| {
                json!({
                    "number": "",
                    "uuid": uuid,
                    "name": name,
                    "profileName": name,
                    "isBlocked": false,
                    "isHidden": hidden,
                    "isArchived": false,
                    "isContact": true,
                })
            })
            .collect(),
    )
}

// Returns the JID to confirm when a known contact asks again. A new request is
// stored as pending and sent to Corvus, which shows it as a message request.
fn record_subscription_request(session: &mut Session, presence: &Presence) -> Option<BareJid> {
    let from = presence.from.as_ref()?;
    let bare = from.to_bare();
    let jid = bare.to_string().to_lowercase();
    if jid == session.own_jid_str {
        return None;
    }
    let key = envelope::direct_key(&jid);
    if session.contacts.contains_key(&key) {
        return Some(bare);
    }
    let changed = !session.pending_requests.contains_key(&key);
    session.pending_requests.insert(key, jid);
    if changed {
        session.notify("contactsChanged", json!({}));
    }
    None
}

async fn handle_presence(
    client: &mut Client,
    session: &mut Session,
    presence: &Presence,
) -> Result<(), String> {
    let room_jids: Vec<BareJid> = session.rooms.keys().cloned().collect();
    let mut changed = false;
    for room_jid in room_jids {
        let mut left = false;
        if let Some(room) = session.rooms.get_mut(&room_jid) {
            match room.handle_presence(presence) {
                Ok(MucEvent::OutsideRoom) => {}
                Ok(MucEvent::SelfLeft) => left = true,
                Ok(_) => changed = true,
                Err(_) => {}
            }
        }
        if left {
            session.rooms.remove(&room_jid);
            changed = true;
        }
    }
    if changed {
        session.notify_rooms_changed();
    }
    if presence.type_ == PresenceType::Subscribe {
        let service = presence
            .from
            .as_ref()
            .map(|from| from.to_bare())
            .filter(|bare| is_local_service_jid(bare, &session.own_jid));
        if let Some(bare) = service {
            // Server components such as pubsub subscribe to our presence; they
            // are not people, so confirm automatically without a message
            // request or a roster contact.
            let key = envelope::direct_key(&bare.to_string().to_lowercase());
            let removed = session.pending_requests.remove(&key).is_some()
                || session.contacts.remove(&key).is_some();
            if removed {
                session.notify("contactsChanged", json!({}));
            }
            client
                .send_stanza(Presence::subscribed().with_to(Jid::from(bare)).into())
                .await
                .map_err(|e| format!("cannot confirm the subscription: {e}"))?;
        } else if let Some(jid) = record_subscription_request(session, presence) {
            client
                .send_stanza(Presence::subscribed().with_to(Jid::from(jid)).into())
                .await
                .map_err(|e| format!("cannot confirm the subscription: {e}"))?;
        }
    } else if presence.type_ == PresenceType::Unsubscribe {
        if let Some(from) = presence.from.as_ref() {
            let jid = from.to_bare().to_string().to_lowercase();
            if session
                .pending_requests
                .remove(&envelope::direct_key(&jid))
                .is_some()
            {
                session.notify("contactsChanged", json!({}));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmpp_parsers::stanza_error::{DefinedCondition, ErrorType, StanzaError};

    #[test]
    fn missing_device_list_is_empty_for_item_not_found() {
        let missing = PepError::ServerError(Box::new(StanzaError::new(
            ErrorType::Cancel,
            DefinedCondition::ItemNotFound,
            "en",
            "Node not found",
        )));
        assert!(is_no_device_list(&missing));
        let forbidden = PepError::ServerError(Box::new(StanzaError::new(
            ErrorType::Auth,
            DefinedCondition::Forbidden,
            "en",
            "Forbidden",
        )));
        assert!(!is_no_device_list(&forbidden));
    }

    #[test]
    fn room_names_become_valid_localparts() {
        assert_eq!(room_localpart("Team Chat"), "team-chat");
        assert_eq!(room_localpart("Ärzte & Freunde"), "aerzte-freunde");
        assert_eq!(room_localpart("  ???  "), "group");
        assert_eq!(room_localpart("Straße"), "strasse");
    }

    #[test]
    fn subscription_requests_are_listed_as_hidden_contacts() {
        let store = Store::open_in_memory().expect("store");
        let (out, _rx) = mpsc::unbounded_channel();
        let mut session = Session {
            account: "bob@example.org".into(),
            own_jid: "bob@example.org".parse().expect("own jid"),
            own_jid_str: "bob@example.org".into(),
            own_device_id: 1,
            store,
            rooms: HashMap::new(),
            room_names: HashMap::new(),
            contacts: HashMap::new(),
            pending_requests: HashMap::new(),
            upload_service: None,
            muc_service: None,
            out,
        };
        let from: Jid = "alice@example.org/phone".parse().expect("sender jid");
        let presence = Presence::subscribe().with_from(from);
        assert!(record_subscription_request(&mut session, &presence).is_none());
        let key = envelope::direct_key("alice@example.org");
        assert!(session.pending_requests.contains_key(&key));
        let listed = contacts_json(&session);
        let rows = listed.as_array().expect("contact rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["uuid"], json!(key));
        assert_eq!(rows[0]["isHidden"], json!(true));

        session.pending_requests.remove(&key);
        session.contacts.insert(key, "alice@example.org".into());
        let listed = contacts_json(&session);
        let rows = listed.as_array().expect("contact rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["isHidden"], json!(false));

        // A known contact that asks again is confirmed, not shown as a request.
        let confirm = record_subscription_request(&mut session, &presence);
        assert_eq!(
            confirm.map(|jid| jid.to_string()),
            Some("alice@example.org".into())
        );
        assert!(session.pending_requests.is_empty());

        // A subscription request from a remote domain-only service JID is a
        // pending contact request too, and can be accepted or declined.
        let service: Jid = "pubsub.other.example".parse().expect("service jid");
        let service_presence = Presence::subscribe().with_from(service);
        assert!(record_subscription_request(&mut session, &service_presence).is_none());
        let service_key = envelope::direct_key("pubsub.other.example");
        assert!(session.pending_requests.contains_key(&service_key));
        assert_eq!(
            accounts::normalize_contact_jid("pubsub.example.org").expect("a contact JID"),
            "pubsub.example.org"
        );
    }

    #[test]
    fn local_server_components_are_not_chat_contacts() {
        let own: BareJid = "alice@draugr.de".parse().expect("own jid");
        assert!(is_local_service_jid(
            &"pubsub.draugr.de".parse().expect("service jid"),
            &own
        ));
        assert!(is_local_service_jid(
            &"draugr.de".parse().expect("domain jid"),
            &own
        ));
        assert!(!is_local_service_jid(
            &"bot@draugr.de".parse().expect("user jid"),
            &own
        ));
        assert!(!is_local_service_jid(
            &"pubsub.example.org".parse().expect("remote jid"),
            &own
        ));
        assert!(!is_local_service_jid(
            &"notdraugr.de".parse().expect("other domain"),
            &own
        ));
        assert!(is_ignored_message_type(&XmppMessage::headline(None)));
        assert!(is_ignored_message_type(&XmppMessage::error(None)));
        assert!(!is_ignored_message_type(&XmppMessage::chat(None)));
        assert!(!is_ignored_message_type(&XmppMessage::normal(None)));
    }

    #[test]
    fn rooms_need_an_at_sign_and_have_no_g_prefix() {
        let room = parse_room("g:Room@Conferences.Example.ORG").expect("a room");
        assert_eq!(room.as_str(), "room@conferences.example.org");
        assert_eq!(
            parse_room("chat@muc.example.org").expect("a room").as_str(),
            "chat@muc.example.org"
        );
        assert!(parse_room("no-at-sign").is_err());
        assert!(parse_room("room@example.org/nick").is_err());
        assert!(parse_room("").is_err());
    }

    #[test]
    fn nicks_are_checked_and_default_to_the_local_part() {
        let jid: BareJid = "Alice@Example.org".parse().expect("a JID");
        assert_eq!(normalize_nick(None, &jid).expect("a nick"), "alice");
        assert_eq!(
            normalize_nick(Some(" Alice "), &jid).expect("a nick"),
            "Alice"
        );
        assert!(normalize_nick(Some("a b"), &jid).is_err());
        assert!(normalize_nick(Some("a/b"), &jid).is_err());
        assert!(normalize_nick(Some(""), &jid).is_err());
    }

    #[test]
    fn recipients_can_be_a_string_or_a_list() {
        let one = json!({"recipient": ["bob@example.org"]});
        assert_eq!(recipient_param(&one), Some("bob@example.org"));
        let two = json!({"recipients": ["bob@example.org"]});
        assert_eq!(recipient_param(&two), Some("bob@example.org"));
        let empty = json!({"recipient": []});
        assert_eq!(recipient_param(&empty), None);
    }

    #[test]
    fn omemo_03_messages_are_parsed_and_decrypted() {
        let mut alice = Store::open_in_memory().expect("alice store");
        let mut bob = Store::open_in_memory().expect("bob store");
        let alice_id =
            install_identity_random(&mut alice, "alice@example.org", 1001, 5, &mut OsRng)
                .expect("alice identity")
                .device_id;
        let bob_id = install_identity_random(&mut bob, "bob@example.org", 2001, 5, &mut OsRng)
            .expect("bob identity")
            .device_id;
        let alice_bundle = old_bundle_from_store(&alice).expect("alice bundle");
        let bob_bundle = old_bundle_from_store(&bob).expect("bob bundle");
        let bob_opk = bob_bundle.prekeys[0].id;
        let kex = bootstrap_and_save_active_oldmemo(
            &mut alice,
            "bob@example.org",
            bob_id,
            &bob_bundle,
            bob_opk,
            [0x77u8; 32],
            random_priv_provider(32),
        )
        .expect("bootstrap oldmemo");

        let encrypted = encrypt_to_peers_oldmemo(
            &mut alice,
            alice_id,
            "hello from 0.3",
            vec![(
                PeerSpecOld {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: Some(kex),
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt oldmemo");
        let xml = encrypted.encode().expect("encode oldmemo");
        let element: Element = xml.parse().expect("parse oldmemo xml");
        let message = XmppMessage::chat(Some("bob@example.org".parse().expect("bob jid")))
            .with_payloads(vec![element]);
        let parsed = parse_encrypted_message(&message)
            .expect("parse oldmemo message")
            .expect("an encrypted payload");
        let EncryptedAny::Oldmemo(parsed) = parsed.1 else {
            panic!("expected OMEMO 0.3");
        };
        assert_eq!(
            inbound_kind_oldmemo(&parsed, bob_id).expect("kind"),
            InboundOldKind::Kex
        );
        let plaintext = receive_first_message_oldmemo(
            &mut bob,
            &parsed,
            bob_id,
            "alice@example.org",
            alice_id,
            alice_bundle.identity_key_ed,
            TrustPolicy::Tofu,
            random_priv_provider(16),
        )
        .expect("decrypt kex oldmemo");
        assert_eq!(plaintext, b"hello from 0.3");

        let followup = encrypt_to_peers_oldmemo(
            &mut alice,
            alice_id,
            "second message",
            vec![(
                PeerSpecOld {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: None,
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt followup");
        assert_eq!(
            inbound_kind_oldmemo(&followup, bob_id).expect("kind"),
            InboundOldKind::Follow
        );
        let plaintext = receive_followup_oldmemo(
            &mut bob,
            &followup,
            bob_id,
            "alice@example.org",
            alice_id,
            random_priv_provider(16),
        )
        .expect("decrypt followup oldmemo");
        assert_eq!(plaintext, b"second message");
    }

    #[test]
    fn empty_omemo_2_messages_keep_the_session_in_sync() {
        let mut alice = Store::open_in_memory().expect("alice store");
        let mut bob = Store::open_in_memory().expect("bob store");
        let alice_id =
            install_identity_random(&mut alice, "alice@example.org", 1001, 5, &mut OsRng)
                .expect("alice identity")
                .device_id;
        let bob_id = install_identity_random(&mut bob, "bob@example.org", 2001, 5, &mut OsRng)
            .expect("bob identity")
            .device_id;
        let bob_bundle = omemo_pep::bundle_from_store(&bob).expect("bob bundle");
        let bob_opk = bob_bundle.prekeys[0].id;
        let kex = bootstrap_and_save_active(
            &mut alice,
            "bob@example.org",
            bob_id,
            &bob_bundle,
            bob_opk,
            [0x77u8; 32],
            random_priv_provider(32),
        )
        .expect("bootstrap OMEMO 2");
        let mut empty_kex = encrypt_to_peers(
            &mut alice,
            alice_id,
            "bob@example.org",
            "first",
            vec![(
                PeerSpec {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: Some(kex),
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt key exchange");
        // QXmpp/Kaidan sends a key-only message to build the session.
        empty_kex.payload = None;
        assert_eq!(
            inbound_kind(&empty_kex, "bob@example.org", bob_id).expect("kind"),
            InboundKind::Kex
        );
        receive_key_only_kex(
            &mut bob,
            &empty_kex,
            "bob@example.org",
            bob_id,
            "alice@example.org",
            alice_id,
            random_priv_provider(16),
        )
        .expect("save key-only key exchange");

        let followup = encrypt_to_peers(
            &mut alice,
            alice_id,
            "bob@example.org",
            "arrives",
            vec![(
                PeerSpec {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: None,
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt followup");
        let recovered = receive_followup(
            &mut bob,
            &followup,
            "bob@example.org",
            bob_id,
            "bob@example.org",
            "alice@example.org",
            alice_id,
            random_priv_provider(16),
        )
        .expect("decrypt followup after key-only key exchange");
        assert_eq!(recovered.body, "arrives");

        let mut empty_followup = encrypt_to_peers(
            &mut alice,
            alice_id,
            "bob@example.org",
            "ack",
            vec![(
                PeerSpec {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: None,
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt empty followup");
        empty_followup.payload = None;
        receive_key_only_followup(
            &mut bob,
            &empty_followup,
            "bob@example.org",
            bob_id,
            "alice@example.org",
            alice_id,
            random_priv_provider(16),
        )
        .expect("save key-only followup");

        let next = encrypt_to_peers(
            &mut alice,
            alice_id,
            "bob@example.org",
            "still arrives",
            vec![(
                PeerSpec {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: None,
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt next message");
        let recovered = receive_followup(
            &mut bob,
            &next,
            "bob@example.org",
            bob_id,
            "bob@example.org",
            "alice@example.org",
            alice_id,
            random_priv_provider(16),
        )
        .expect("decrypt after key-only followup");
        assert_eq!(recovered.body, "still arrives");
    }

    #[test]
    fn pending_key_exchange_is_resent_until_the_peer_answers() {
        let mut alice = Store::open_in_memory().expect("alice store");
        let mut bob = Store::open_in_memory().expect("bob store");
        let alice_id =
            install_identity_random(&mut alice, "alice@example.org", 1001, 5, &mut OsRng)
                .expect("alice identity")
                .device_id;
        let bob_id = install_identity_random(&mut bob, "bob@example.org", 2001, 5, &mut OsRng)
            .expect("bob identity")
            .device_id;
        let bob_bundle = omemo_pep::bundle_from_store(&bob).expect("bob bundle");
        let bob_opk = bob_bundle.prekeys[0].id;
        let first_kex = bootstrap_and_save_active(
            &mut alice,
            "bob@example.org",
            bob_id,
            &bob_bundle,
            bob_opk,
            [0x77u8; 32],
            random_priv_provider(32),
        )
        .expect("bootstrap OMEMO 2");

        // First sending attempt is lost before reaching Bob.
        let _lost = encrypt_to_peers(
            &mut alice,
            alice_id,
            "bob@example.org",
            "lost",
            vec![(
                PeerSpec {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: Some(first_kex),
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt lost key exchange");

        let stored = alice
            .load_pending_kex(Backend::Twomemo, "bob@example.org", bob_id)
            .expect("load pending kex")
            .expect("pending kex is kept");
        let retry_kex = KexCarrier {
            pk_id: stored.pk_id,
            spk_id: stored.spk_id,
            ik: stored.ik,
            ek: stored.ek,
        };
        let retry = encrypt_to_peers(
            &mut alice,
            alice_id,
            "bob@example.org",
            "second",
            vec![(
                PeerSpec {
                    jid: "bob@example.org",
                    device_id: bob_id,
                    kex: Some(retry_kex),
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt retried key exchange");
        assert!(retry.keys[0].keys[0].kex, "retry is still a key exchange");
        let recovered = receive_first_message(
            &mut bob,
            &retry,
            "bob@example.org",
            bob_id,
            "bob@example.org",
            "alice@example.org",
            alice_id,
            TrustPolicy::Tofu,
            random_priv_provider(16),
        )
        .expect("decrypt retried key exchange");
        assert_eq!(recovered.body, "second");

        // Bob answers, so Alice stops wrapping messages in a key exchange.
        let reply = encrypt_to_peers(
            &mut bob,
            bob_id,
            "alice@example.org",
            "reply",
            vec![(
                PeerSpec {
                    jid: "alice@example.org",
                    device_id: alice_id,
                    kex: None,
                },
                random_priv_provider(16),
            )],
        )
        .expect("encrypt reply");
        let recovered = receive_followup(
            &mut alice,
            &reply,
            "alice@example.org",
            alice_id,
            "alice@example.org",
            "bob@example.org",
            bob_id,
            random_priv_provider(16),
        )
        .expect("decrypt reply");
        assert_eq!(recovered.body, "reply");
        assert!(
            alice
                .load_pending_kex(Backend::Twomemo, "bob@example.org", bob_id)
                .expect("load pending kex")
                .is_none(),
            "peer answer clears pending kex"
        );
    }

    #[test]
    fn an_incoming_plaintext_body_is_read_from_the_message() {
        let element: Element = "<message xmlns='jabber:client' from='bob@example.org' type='chat'><body>a &lt; b &amp; c</body></message>"
            .parse()
            .expect("a message stanza");
        let message = XmppMessage::try_from(element).expect("a parsed message");
        assert_eq!(plaintext_body(&message).as_deref(), Some("a < b & c"));
        assert!(plaintext_body(&XmppMessage::chat(None)).is_none());
    }

    #[test]
    fn sce_sender_must_match_the_stanza_sender() {
        assert!(sce_from_matches("bob@example.org", "bob@example.org"));
        assert!(sce_from_matches("Bob@Example.ORG/phone", "bob@example.org"));
        assert!(!sce_from_matches("mallory@example.org", "bob@example.org"));
        assert!(!sce_from_matches(
            "bob@example.org@evil.test",
            "bob@example.org"
        ));
        assert!(!sce_from_matches("", "bob@example.org"));
        assert!(!sce_from_matches("not a jid", "bob@example.org"));
    }

    #[test]
    fn an_unknown_message_sender_stays_a_hidden_request() {
        let store = Store::open_in_memory().expect("store");
        let (out, _rx) = mpsc::unbounded_channel();
        let mut session = Session {
            account: "bob@example.org".into(),
            own_jid: "bob@example.org".parse().expect("own jid"),
            own_jid_str: "bob@example.org".into(),
            own_device_id: 1,
            store,
            rooms: HashMap::new(),
            room_names: HashMap::new(),
            contacts: HashMap::new(),
            pending_requests: HashMap::new(),
            upload_service: None,
            muc_service: None,
            out,
        };
        record_incoming_sender(&mut session, "alice@example.org");
        let key = envelope::direct_key("alice@example.org");
        assert!(session.pending_requests.contains_key(&key));
        assert!(!session.contacts.contains_key(&key));
        let listed = contacts_json(&session);
        assert_eq!(listed[0]["isHidden"], json!(true));

        // Calling again does not duplicate or accept the request.
        record_incoming_sender(&mut session, "alice@example.org");
        assert_eq!(session.pending_requests.len(), 1);

        // An accepted contact stays visible.
        session.pending_requests.remove(&key);
        session
            .contacts
            .insert(key.clone(), "alice@example.org".into());
        record_incoming_sender(&mut session, "alice@example.org");
        assert!(!session.pending_requests.contains_key(&key));
        let listed = contacts_json(&session);
        assert_eq!(listed[0]["isHidden"], json!(false));
    }

    #[test]
    fn roster_items_are_loaded_as_contacts_and_not_requests() {
        let store = Store::open_in_memory().expect("store");
        let (out, _rx) = mpsc::unbounded_channel();
        let mut session = Session {
            account: "bob@example.org".into(),
            own_jid: "bob@example.org".parse().expect("own jid"),
            own_jid_str: "bob@example.org".into(),
            own_device_id: 1,
            store,
            rooms: HashMap::new(),
            room_names: HashMap::new(),
            contacts: HashMap::new(),
            pending_requests: HashMap::new(),
            upload_service: None,
            muc_service: None,
            out,
        };
        let alice_key = envelope::direct_key("alice@example.org");
        let bob_key = envelope::direct_key("carol@example.org");
        session
            .pending_requests
            .insert(alice_key.clone(), "alice@example.org".into());
        let service_key = envelope::direct_key("pubsub.example.org");
        session
            .pending_requests
            .insert(service_key.clone(), "pubsub.example.org".into());
        let roster = Roster::try_from(
            Element::from_str(
                "<query xmlns='jabber:iq:roster'>\
                 <item jid='Alice@Example.org' subscription='both'/>\
                 <item jid='carol@example.org' subscription='none' ask='subscribe'/>\
                 <item jid='dave@example.org' subscription='none'/>\
                 <item jid='pubsub.example.org' subscription='from'/>\
                 </query>",
            )
            .expect("roster xml"),
        )
        .expect("roster");
        assert!(apply_roster(&mut session, &roster));
        assert!(session.contacts.contains_key(&alice_key));
        assert!(session.contacts.contains_key(&bob_key));
        assert!(session.pending_requests.is_empty());
        // The local pubsub service stays invisible as a contact or request.
        assert!(!session.contacts.contains_key(&service_key));
        // An item without subscription and without an outgoing request does
        // not become a visible contact.
        assert!(!session
            .contacts
            .contains_key(&envelope::direct_key("dave@example.org")));
        let rows = contacts_json(&session);
        let rows = rows.as_array().expect("contact rows");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row["isHidden"] == json!(false)));

        // A roster push with subscription='remove' removes the contact.
        let remove = Roster::try_from(
            Element::from_str(
                "<query xmlns='jabber:iq:roster'><item jid='alice@example.org' subscription='remove'/></query>",
            )
            .expect("roster xml"),
        )
        .expect("roster");
        assert!(apply_roster(&mut session, &remove));
        assert!(!session.contacts.contains_key(&alice_key));
        assert!(session.contacts.contains_key(&bob_key));
    }

    #[test]
    fn stored_identities_are_listed_with_fingerprints() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .record_first_seen("alice@example.org", 42, &[0xABu8; 32], TrustState::Trusted)
            .expect("device");
        let (out, _rx) = mpsc::unbounded_channel();
        let session = Session {
            account: "bob@example.org".into(),
            own_jid: "bob@example.org".parse().expect("own jid"),
            own_jid_str: "bob@example.org".into(),
            own_device_id: 1,
            store,
            rooms: HashMap::new(),
            room_names: HashMap::new(),
            contacts: HashMap::new(),
            pending_requests: HashMap::new(),
            upload_service: None,
            muc_service: None,
            out,
        };
        let all = list_identities(&session, &json!({})).expect("identities");
        let rows = all.as_array().expect("array");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["number"], json!("alice@example.org"));
        assert_eq!(rows[0]["uuid"], json!("xmpp:alice@example.org"));
        assert_eq!(rows[0]["fingerprint"], json!(hex::encode([0xABu8; 32])));
        assert_eq!(rows[0]["trustLevel"], json!("TRUSTED_UNVERIFIED"));
        assert_eq!(rows[0]["safetyNumber"], json!(""));
        assert!(
            rows[0]["addedTimestamp"].as_i64().unwrap() > 1_000_000_000_000,
            "addedTimestamp must be in milliseconds"
        );
        assert_eq!(rows[0]["deviceId"], json!(42));
        let filtered =
            list_identities(&session, &json!({"number": "bob@example.org"})).expect("filtered");
        assert!(filtered.as_array().unwrap().is_empty());
    }

    #[test]
    fn avatar_images_need_a_png_header_with_dimensions() {
        let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        png.extend_from_slice(&96u32.to_be_bytes());
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]);
        assert_eq!(png_dimensions(&png), Ok((96, 64)));
        assert!(png_dimensions(b"not an image at all, just bytes").is_err());
        assert!(png_dimensions(b"\x89PNG\r\n\x1a\n").is_err());
    }

    #[test]
    fn roster_pushes_are_only_accepted_from_the_own_account_or_server() {
        let own: BareJid = "alice@example.org".parse().expect("own jid");
        assert!(is_own_roster_sender(None, &own));
        assert!(is_own_roster_sender(
            Some(&"alice@example.org".parse::<Jid>().expect("jid")),
            &own
        ));
        assert!(is_own_roster_sender(
            Some(&"alice@example.org/phone".parse::<Jid>().expect("jid")),
            &own
        ));
        assert!(is_own_roster_sender(
            Some(&"example.org".parse::<Jid>().expect("jid")),
            &own
        ));
        for other in [
            "bob@example.org",
            "mallory@evil.test",
            "pubsub.example.org",
            "example.org/other",
        ] {
            let jid: Jid = other.parse().expect("jid");
            assert!(
                !is_own_roster_sender(Some(&jid), &own),
                "must reject roster push from {other}"
            );
        }
    }

    fn empty_session_with_store(store: Store) -> Session {
        let (out, _rx) = mpsc::unbounded_channel();
        Session {
            account: "bob@example.org".into(),
            own_jid: "bob@example.org".parse().expect("own jid"),
            own_jid_str: "bob@example.org".into(),
            own_device_id: 1,
            store,
            rooms: HashMap::new(),
            room_names: HashMap::new(),
            contacts: HashMap::new(),
            pending_requests: HashMap::new(),
            upload_service: None,
            muc_service: None,
            out,
        }
    }

    #[test]
    fn devices_can_be_marked_untrusted_and_back() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .record_first_seen("alice@example.org", 42, &[0xABu8; 32], TrustState::Pending)
            .expect("device");
        let mut session = empty_session_with_store(store);
        set_identity_trust(
            &mut session,
            &json!({"recipient": "alice@example.org", "deviceId": 42, "trustLevel": "UNTRUSTED"}),
        )
        .expect("mark untrusted");
        assert_eq!(
            session
                .store
                .trusted_device("alice@example.org", 42)
                .expect("trust")
                .expect("device")
                .state,
            TrustState::Untrusted
        );
        let listed =
            list_identities(&session, &json!({"number": "alice@example.org"})).expect("identities");
        assert_eq!(listed[0]["trustLevel"], json!("UNTRUSTED"));
        set_identity_trust(
            &mut session,
            &json!({"recipient": "alice@example.org", "trustAllKnownKeys": true}),
        )
        .expect("mark trusted");
        assert_eq!(
            session
                .store
                .trusted_device("alice@example.org", 42)
                .expect("trust")
                .expect("device")
                .state,
            TrustState::Trusted
        );
        assert!(set_identity_trust(
            &mut session,
            &json!({"recipient": "alice@example.org", "deviceId": 99, "trustLevel": "UNTRUSTED"}),
        )
        .is_err());
        assert!(
            set_identity_trust(&mut session, &json!({"recipient": "alice@example.org"}),).is_err()
        );
    }

    #[test]
    fn new_device_ids_are_capped_per_jid() {
        let mut store = Store::open_in_memory().expect("store");
        for device in 1..=MAX_DEVICES_PER_JID as u32 {
            store
                .record_first_seen(
                    "alice@example.org",
                    device,
                    &[0xABu8; 32],
                    TrustState::Pending,
                )
                .expect("device");
        }
        assert!(ensure_device_slot(&store, "alice@example.org", 1).is_ok());
        assert!(
            ensure_device_slot(&store, "alice@example.org", MAX_DEVICES_PER_JID as u32 + 1)
                .is_err()
        );
        assert!(ensure_device_slot(&store, "bob@example.org", 1).is_ok());
    }

    #[test]
    fn encrypted_uploads_hide_the_file_metadata_from_the_server() {
        assert_eq!(
            upload_slot_metadata("secret-plan.pdf", "application/pdf", true),
            ("attachment.pdf".to_owned(), "application/octet-stream")
        );
        assert_eq!(
            upload_slot_metadata("README", "text/plain", true),
            ("attachment".to_owned(), "application/octet-stream")
        );
        assert_eq!(
            upload_slot_metadata("weird.p@f", "application/octet-stream", true),
            ("attachment".to_owned(), "application/octet-stream")
        );
        assert_eq!(
            upload_slot_metadata("photo.jpg", "image/jpeg", false),
            ("photo.jpg".to_owned(), "image/jpeg")
        );
    }

    #[test]
    fn avatar_metadata_uses_the_sha1_of_the_image() {
        let bytes = b"avatar bytes";
        let (hash, metadata) = avatar_metadata(bytes, 64, 64).expect("metadata");
        assert_eq!(hash, sha1_hex(bytes));
        assert_eq!(hash, "a4654634f952c95b523a08c06db0a0ca6a47b85b");
        let element: Element = metadata.clone().into();
        let parsed = AvatarMetadata::try_from(element).expect("metadata element");
        assert_eq!(parsed, metadata);
        let info = &parsed.infos[0];
        assert_eq!(info.bytes, bytes.len() as u32);
        assert_eq!(info.width, Some(64));
        assert_eq!(info.height, Some(64));
        assert_eq!(info.type_, "image/png");
        assert_eq!(info.id.to_hex(), hash);
        assert_eq!(info.url, None);
    }

    #[test]
    fn vcard_profile_reads_name_and_note() {
        let xml = "<vCard xmlns='vcard-temp'><FN>Alice Example</FN><NICKNAME>ali</NICKNAME><NOTE>Hello there</NOTE></vCard>";
        let element = Element::from_str(xml).expect("vCard element");
        let vcard = VCard::try_from(element).expect("vCard");
        let jid: BareJid = "alice@example.org".parse().expect("jid");
        let profile = vcard_profile_json(&jid, Some(&vcard));
        assert_eq!(profile["name"], json!("Alice Example"));
        assert_eq!(profile["username"], json!("alice"));
        assert_eq!(profile["address"], json!("alice@example.org"));
        assert_eq!(profile["about"], json!("Hello there"));
    }

    #[test]
    fn vcard_profile_falls_back_to_structured_name_and_description() {
        let xml = "<vCard xmlns='vcard-temp'><N><GIVEN>Bob</GIVEN><FAMILY>Builder</FAMILY></N><DESC>Busy</DESC></vCard>";
        let element = Element::from_str(xml).expect("vCard element");
        let vcard = VCard::try_from(element).expect("vCard");
        let jid: BareJid = "bob@example.org".parse().expect("jid");
        let profile = vcard_profile_json(&jid, Some(&vcard));
        assert_eq!(profile["name"], json!("Bob Builder"));
        assert_eq!(profile["about"], json!("Busy"));
    }

    #[test]
    fn missing_vcard_keeps_the_jid_as_address_and_username() {
        let jid: BareJid = "carol@example.org".parse().expect("jid");
        let profile = vcard_profile_json(&jid, None);
        assert_eq!(profile["name"], json!(""));
        assert_eq!(profile["username"], json!("carol"));
        assert_eq!(profile["address"], json!("carol@example.org"));
        assert_eq!(profile["about"], json!(""));
    }
}
