//! Turns one XMPP message into the envelope shape Corvus reads, and holds the
//! small text helpers the connection module shares.
//!
//! Corvus parses the same JSON for every backend: `sourceUuid`/`source` name
//! the author, `sourceName` is the display name and `dataMessage` carries the
//! text. MUC messages add `groupInfo` with the room bare JID as group id/name.
//! Direct chat keys are `xmpp:<lower-case bare JID>`; MUC chat keys are
//! `g:<lower-case room bare JID>`, so the local source keys are `xmpp:...`.

use crate::attachments::IncomingAttachment;
use serde_json::{json, Value};

/// Error prefix the backend uses when a message can only go out unencrypted.
/// Corvus matches this prefix exactly and asks the user before retrying with
/// `allowPlaintext: true` (or refuses when plaintext is switched off for the
/// account).
pub const PLAINTEXT_CONFIRMATION_PREFIX: &str = "plaintext confirmation required: ";

/// Builds the error text for the plaintext confirmation flow.
pub fn plaintext_confirmation(reason: &str) -> String {
    format!("{PLAINTEXT_CONFIRMATION_PREFIX}{reason}")
}

/// Group data of one incoming MUC message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Room bare JID (lower case); Corvus keys the chat as `g:<id>`.
    pub id: String,
    /// Display name of the group.
    pub name: String,
}

/// One incoming text message, already reduced to what the envelope needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    /// Room data for a MUC message, `None` for a direct message.
    pub group: Option<Group>,
    /// Display name: the occupant nick or the peer JID.
    pub sender_nick: String,
    /// The local conversation key of the author, `xmpp:...`.
    pub sender_key: String,
    pub body: String,
    pub attachments: Vec<IncomingAttachment>,
    pub ts_ms: i64,
    /// True when the message was decrypted from OMEMO; false for plaintext.
    pub encrypted: bool,
}

impl Incoming {
    pub fn to_envelope(&self) -> Option<Value> {
        if self.body.trim().is_empty() && self.attachments.is_empty() {
            return None;
        }
        let mut data = json!({
            "timestamp": self.ts_ms,
            "message": self.body,
            "expiresInSeconds": 0,
        });
        if !self.attachments.is_empty() {
            let items: Vec<Value> = self
                .attachments
                .iter()
                .map(|attachment| {
                    let mut item = json!({
                        "id": attachment.id,
                        "contentType": attachment.content_type,
                        "filename": attachment.filename,
                        "size": attachment.size,
                    });
                    if attachment.width > 0 {
                        item["width"] = json!(attachment.width);
                    }
                    if attachment.height > 0 {
                        item["height"] = json!(attachment.height);
                    }
                    item
                })
                .collect();
            data["attachments"] = Value::Array(items);
        }
        if let Some(group) = &self.group {
            data["groupInfo"] = json!({"groupId": group.id, "groupName": group.name});
        }
        Some(json!({
            "sourceUuid": self.sender_key,
            "source": self.sender_key,
            "sourceName": self.sender_nick,
            "timestamp": self.ts_ms,
            "encrypted": self.encrypted,
            "dataMessage": data,
        }))
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Parses an RFC 3339 timestamp from an SCE `<time>` element, falling back to
/// the current time when it is missing or invalid.
pub fn timestamp_or_now(stamp: Option<&str>) -> i64 {
    stamp
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value.trim()).ok())
        .map(|time| time.timestamp_millis())
        .unwrap_or_else(now_ms)
}

/// Local direct chat key of a peer, `xmpp:<lower-case bare JID>`.
pub fn direct_key(bare_jid: &str) -> String {
    format!("xmpp:{}", bare_jid.trim().to_lowercase())
}

/// Local key of a MUC occupant: the real JID when the room reveals it, else
/// the occupant nick qualified with the room so two rooms cannot collide.
pub fn occupant_key(room: &str, nick: &str, real_jid: Option<&str>) -> String {
    match real_jid {
        Some(jid) => direct_key(jid),
        None => format!(
            "xmpp:{}@{}",
            nick.trim().to_lowercase(),
            room.trim().to_lowercase()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn incoming() -> Incoming {
        Incoming {
            group: None,
            sender_nick: "bob@example.org".into(),
            sender_key: "xmpp:bob@example.org".into(),
            body: "hello".into(),
            attachments: Vec::new(),
            ts_ms: 1_700_000_000_000,
            encrypted: true,
        }
    }

    #[test]
    fn a_direct_message_has_no_group() {
        let envelope = incoming().to_envelope().expect("a message");
        assert_eq!(envelope["sourceUuid"], json!("xmpp:bob@example.org"));
        assert_eq!(envelope["source"], json!("xmpp:bob@example.org"));
        assert_eq!(envelope["sourceName"], json!("bob@example.org"));
        assert_eq!(envelope["timestamp"], json!(1_700_000_000_000i64));
        assert_eq!(envelope["dataMessage"]["message"], json!("hello"));
        assert_eq!(envelope["encrypted"], json!(true));
        assert!(envelope["dataMessage"].get("groupInfo").is_none());
    }

    #[test]
    fn a_room_message_carries_the_room_as_group() {
        let mut message = incoming();
        message.group = Some(Group {
            id: "chat@conference.example.org".into(),
            name: "chat@conference.example.org".into(),
        });
        let envelope = message.to_envelope().expect("a message");
        assert_eq!(
            envelope["dataMessage"]["groupInfo"]["groupId"],
            json!("chat@conference.example.org")
        );
        assert_eq!(
            envelope["dataMessage"]["groupInfo"]["groupName"],
            json!("chat@conference.example.org")
        );
    }

    #[test]
    fn a_plaintext_message_is_marked_unencrypted() {
        let mut message = incoming();
        message.encrypted = false;
        let envelope = message.to_envelope().expect("a message");
        assert_eq!(envelope["encrypted"], json!(false));
    }

    #[test]
    fn an_empty_message_is_dropped() {
        let mut message = incoming();
        message.body = "  ".into();
        assert!(message.to_envelope().is_none());
    }

    #[test]
    fn an_attachment_only_message_is_kept() {
        let mut message = incoming();
        message.body.clear();
        message.attachments.push(IncomingAttachment {
            id: "xmpp-123".into(),
            content_type: "image/png".into(),
            filename: "photo.png".into(),
            size: 1234,
            width: 640,
            height: 480,
        });
        let envelope = message.to_envelope().expect("a message");
        let attachment = &envelope["dataMessage"]["attachments"][0];
        assert_eq!(attachment["id"], json!("xmpp-123"));
        assert_eq!(attachment["contentType"], json!("image/png"));
        assert_eq!(attachment["filename"], json!("photo.png"));
        assert_eq!(attachment["size"], json!(1234));
        assert_eq!(attachment["width"], json!(640));
        assert_eq!(attachment["height"], json!(480));
    }

    #[test]
    fn conversation_keys_are_lower_case_and_prefixed() {
        assert_eq!(direct_key(" Bob@Example.ORG "), "xmpp:bob@example.org");
        assert_eq!(
            occupant_key("Room@Conf.Example", "Carol", Some("Carol@Example.ORG")),
            "xmpp:carol@example.org"
        );
        assert_eq!(
            occupant_key("Room@Conf.Example", "Carol", None),
            "xmpp:carol@room@conf.example"
        );
    }

    #[test]
    fn sce_timestamps_are_parsed_and_fall_back_to_now() {
        assert_eq!(
            timestamp_or_now(Some("2023-11-14T22:13:20Z")),
            1_700_000_000_000
        );
        let now = timestamp_or_now(Some("not a date"));
        assert!((now - now_ms()).abs() < 5_000);
        let now = timestamp_or_now(None);
        assert!((now - now_ms()).abs() < 5_000);
    }

    #[test]
    fn the_plaintext_prefix_is_stable() {
        assert_eq!(
            plaintext_confirmation("no devices"),
            "plaintext confirmation required: no devices"
        );
        assert_eq!(
            PLAINTEXT_CONFIRMATION_PREFIX,
            "plaintext confirmation required: "
        );
    }
}
