//! Attachments for XMPP messages.
//!
//! Outbound files use two encrypted uploads: AES-256-CBC-PKCS7 for Stateless
//! File Sharing (XEP-0447/0448, matching QXmpp/Kaidan) and AES-256-GCM with an
//! appended tag for the `aesgcm://` URL (XEP-0454, used by Gajim and the
//! body fallback). Both use HTTP File Upload (XEP-0363) inside OMEMO 2 SCE
//! content; OMEMO 0.3 and plaintext fallbacks carry only the `aesgcm://` URL.
//!
//! Inbound files are recognised from SFS/ESFS, `aesgcm://` URLs (body or OOB)
//! and the Gajim/Conversations format. Metadata and keys stay in the account
//! directory; the decrypted bytes are cached next to it.

use crate::accounts;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;
use url::{Host, Url};
use xmpp_parsers::minidom::Element;

pub const MAX_ATTACHMENT_BYTES: usize = 50 * 1024 * 1024;
const DOWNLOAD_LIMIT: u64 = MAX_ATTACHMENT_BYTES as u64 + 64;
const MAX_ATTACHMENT_REDIRECTS: usize = 5;
const MAX_ATTACHMENTS_PER_MESSAGE: usize = 32;
const MAX_STORED_ATTACHMENTS: usize = 1000;

pub const NS_SFS: &str = "urn:xmpp:sfs:0";
pub const NS_ESFS: &str = "urn:xmpp:esfs:0";
pub const NS_FILE_METADATA: &str = "urn:xmpp:file:metadata:0";
pub const NS_HASHES: &str = "urn:xmpp:hashes:2";
pub const NS_URL_DATA: &str = "http://jabber.org/protocol/url-data";
pub const NS_OOB: &str = "jabber:x:oob";
pub const NS_FALLBACK: &str = "urn:xmpp:fallback:0";
pub const NS_UPLOAD: &str = "urn:xmpp:http:upload:0";
pub const NS_DISCO_INFO: &str = "http://jabber.org/protocol/disco#info";
pub const NS_DISCO_ITEMS: &str = "http://jabber.org/protocol/disco#items";
pub const NS_XDATA: &str = "jabber:x:data";

pub const CIPHER_AES128_GCM: &str = "urn:xmpp:ciphers:aes-128-gcm-nopadding:0";
pub const CIPHER_AES256_GCM: &str = "urn:xmpp:ciphers:aes-256-gcm-nopadding:0";
pub const CIPHER_AES256_CBC: &str = "urn:xmpp:ciphers:aes-256-cbc-pkcs7:0";

/// Metadata of one attachment as it appears in the Corvus envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingAttachment {
    pub id: String,
    pub content_type: String,
    pub filename: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
}

/// Stored metadata and decryption keys of one attachment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttachmentRecord {
    pub id: String,
    /// HTTP(S) URL of the uploaded (possibly encrypted) file.
    pub url: String,
    pub content_type: String,
    pub filename: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    /// `None` when the file is not encrypted.
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub key_b64: Option<String>,
    #[serde(default)]
    pub iv_b64: Option<String>,
    /// Base64 SHA-256 of the plaintext (XEP-0300).
    #[serde(default)]
    pub sha256_b64: Option<String>,
    /// Base64 SHA-256 of the uploaded ciphertext.
    #[serde(default)]
    pub encrypted_sha256_b64: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ParsedAttachment {
    pub record: AttachmentRecord,
    pub meta: IncomingAttachment,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedContent {
    pub body: String,
    pub attachments: Vec<ParsedAttachment>,
    /// True for a fallback-only message (for example a XEP-0447 fallback
    /// without the file-sharing element) that should not be shown.
    pub dropped: bool,
}

/// One prepared outbound attachment after upload.
#[derive(Clone, Debug)]
pub struct PreparedAttachment {
    pub url: String,
    /// `aesgcm://...` URL when the upload is encrypted.
    pub aesgcm_url: Option<String>,
    pub sfs_xml: String,
}

#[derive(Clone, Debug)]
pub struct UploadSlot {
    pub put_url: String,
    pub get_url: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoInfo {
    pub upload: bool,
    pub max_file_size: Option<u64>,
    pub conference: bool,
}

/// One item of a disco#items answer, as a MUC service lists its rooms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoRoom {
    pub jid: String,
    pub name: String,
}

// --------------------------------------------------------------------- crypto

pub fn sha256_b64(data: &[u8]) -> String {
    B64.encode(Sha256::digest(data))
}

fn verify_sha256(data: &[u8], expected_b64: &str) -> Result<(), String> {
    let expected = B64
        .decode(expected_b64.trim())
        .map_err(|e| format!("invalid sha-256 hash: {e}"))?;
    if Sha256::digest(data).as_slice() != expected.as_slice() {
        return Err("the SHA-256 hash does not match".into());
    }
    Ok(())
}

/// Encrypts `plain` with AES-256-CBC and PKCS#7 padding.
pub fn encrypt_cbc(plain: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 32 || iv.len() != 16 {
        return Err("AES-256-CBC needs a 32-byte key and a 16-byte IV".into());
    }
    let encryptor = cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
        .map_err(|e| format!("cannot use the key: {e}"))?;
    let mut buffer = vec![0u8; plain.len() + 16];
    buffer[..plain.len()].copy_from_slice(plain);
    let length = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut buffer, plain.len())
        .map_err(|_| "cannot encrypt the attachment".to_string())?
        .len();
    buffer.truncate(length);
    Ok(buffer)
}

/// Encrypts `plain` with AES-256-GCM; the 16-byte tag is appended.
pub fn encrypt_gcm(plain: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 32 || iv.len() != 12 {
        return Err("AES-256-GCM needs a 32-byte key and a 12-byte IV".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cannot use the key: {e}"))?;
    cipher
        .encrypt(Nonce::from_slice(iv), plain)
        .map_err(|_| "cannot encrypt the attachment".to_string())
}

/// Decrypts an attachment payload with the cipher named by ESFS/XEP-0454.
pub fn decrypt_payload(
    cipher: &str,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, String> {
    match cipher {
        CIPHER_AES256_GCM => {
            if key.len() != 32 || iv.len() != 12 {
                return Err("AES-256-GCM needs a 32-byte key and a 12-byte IV".into());
            }
            let cipher =
                Aes256Gcm::new_from_slice(key).map_err(|e| format!("cannot use the key: {e}"))?;
            cipher
                .decrypt(Nonce::from_slice(iv), data)
                .map_err(|_| "cannot decrypt the attachment (wrong key or damaged data)".into())
        }
        CIPHER_AES128_GCM => {
            if key.len() != 16 || iv.len() != 12 {
                return Err("AES-128-GCM needs a 16-byte key and a 12-byte IV".into());
            }
            let cipher =
                Aes128Gcm::new_from_slice(key).map_err(|e| format!("cannot use the key: {e}"))?;
            cipher
                .decrypt(Nonce::from_slice(iv), data)
                .map_err(|_| "cannot decrypt the attachment (wrong key or damaged data)".into())
        }
        CIPHER_AES256_CBC => {
            if key.len() != 32 || (iv.len() != 16 && iv.len() != 32) {
                return Err("AES-256-CBC needs a 32-byte key and a 16-byte IV".into());
            }
            if data.is_empty() || data.len() % 16 != 0 {
                return Err("the CBC ciphertext length is invalid".into());
            }
            // QXmpp generates a 32-byte IV for AES-256-CBC and OpenSSL/QCA
            // use the first 16 bytes, which is the AES block size.
            let iv = &iv[..16];
            let decryptor = cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|e| format!("cannot use the key: {e}"))?;
            let mut buffer = data.to_vec();
            decryptor
                .decrypt_padded_vec_mut::<Pkcs7>(&mut buffer)
                .map_err(|_| "cannot decrypt the attachment (wrong key or damaged data)".into())
        }
        other => Err(format!("unsupported attachment cipher {other:?}")),
    }
}

fn is_supported_cipher(cipher: &str) -> bool {
    matches!(
        cipher,
        CIPHER_AES128_GCM | CIPHER_AES256_GCM | CIPHER_AES256_CBC
    )
}

// ------------------------------------------------------------------ aesgcm URL

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AesGcmUrl {
    /// HTTPS download URL without the fragment.
    pub url: String,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
}

/// Checks an attachment URL before any HTTP request or request metadata is
/// accepted: only public HTTPS hosts without embedded credentials are allowed.
pub fn validate_attachment_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("invalid attachment URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("attachment URLs must use https".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("attachment URLs must not contain credentials".into());
    }
    if parsed.port() == Some(0) {
        return Err("the attachment URL has an invalid port".into());
    }
    let host = parsed
        .host()
        .ok_or_else(|| "the attachment URL has no host".to_string())?;
    match host {
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err("the attachment URL points to a local host".into());
            }
        }
        Host::Ipv4(ip) => {
            if !is_public_ip(IpAddr::V4(ip)) {
                return Err("the attachment URL points to a private address".into());
            }
        }
        Host::Ipv6(ip) => {
            if !is_public_ip(IpAddr::V6(ip)) {
                return Err("the attachment URL points to a private address".into());
            }
        }
    }
    Ok(parsed)
}

/// True for globally routable unicast addresses. Loopback, private, link-local,
/// shared, multicast, documentation and reserved ranges are refused so peer
/// supplied attachment URLs cannot make the backend reach local services.
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (b & 0xC0) == 64)
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xF0) == 16)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (b & 0xFE) == 18)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = ip.segments();
    let first = segments[0];
    !(ip.is_unspecified()
        || ip.is_loopback()
        // IPv4-compatible (::/96) and IPv4-translated (::ffff:0:0/96)
        || (segments[0] == 0
            && segments[1] == 0
            && segments[2] == 0
            && segments[3] == 0
            && (segments[4] == 0 || (segments[4] == 0xFFFF && segments[5] == 0)))
        // NAT64 well-known prefix and local-use prefix
        || (first == 0x0064 && segments[1] == 0xFF9B)
        // Discard-only prefix 100::/64
        || (first == 0x0100
            && segments[1] == 0
            && segments[2] == 0
            && segments[3] == 0)
        // Teredo, benchmarking, ORCHID, documentation
        || (first == 0x2001
            && (segments[1] == 0x0000
                || segments[1] == 0x0002
                || (segments[1] & 0xFFF0) == 0x0010
                || (segments[1] & 0xFFF0) == 0x0020
                || segments[1] == 0x0DB8))
        // 6to4
        || first == 0x2002
        // Unique-local, link-local, site-local, multicast
        || (first & 0xFE00) == 0xFC00
        || (first & 0xFFC0) == 0xFE80
        || (first & 0xFFC0) == 0xFEC0
        || (first & 0xFF00) == 0xFF00)
}

/// Resolves names with the system resolver and drops every non-public address,
/// so a hostname that resolves to loopback or a LAN address is refused.
#[derive(Debug, Default)]
struct PublicOnlyResolver {
    inner: DefaultResolver,
}

impl Resolver for PublicOnlyResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let resolved = self.inner.resolve(uri, config, timeout)?;
        let mut out = self.empty();
        for addr in resolved.iter() {
            if is_public_ip(addr.ip()) {
                let _ = out.try_push(*addr);
            }
        }
        if out.is_empty() {
            Err(ureq::Error::HostNotFound)
        } else {
            Ok(out)
        }
    }
}

/// Builds `aesgcm://host/path#<iv-hex><key-hex>` from an HTTPS upload URL.
pub fn aesgcm_url_from(url: &str, key: &[u8], iv: &[u8]) -> Result<String, String> {
    validate_attachment_url(url)?;
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "the upload URL must use https".to_string())?;
    if rest.is_empty() || rest.contains('#') {
        return Err("the upload URL is invalid".into());
    }
    if key.len() != 32 || iv.len() != 12 {
        return Err("AES-256-GCM needs a 32-byte key and a 12-byte IV".into());
    }
    Ok(format!(
        "aesgcm://{rest}#{}{}",
        hex::encode(iv),
        hex::encode(key)
    ))
}

/// Parses a strict XEP-0454 `aesgcm://` URL.
pub fn parse_aesgcm_url(raw: &str) -> Option<AesGcmUrl> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("aesgcm://")?;
    let (host_path, fragment) = rest.split_once('#')?;
    if host_path.is_empty() || fragment.len() != 88 {
        return None;
    }
    if !fragment.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let iv = hex::decode(&fragment[..24]).ok()?;
    let key = hex::decode(&fragment[24..]).ok()?;
    if iv.len() != 12 || key.len() != 32 {
        return None;
    }
    let url = format!("https://{host_path}");
    validate_attachment_url(&url).ok()?;
    Some(AesGcmUrl { url, key, iv })
}

// ---------------------------------------------------------------------- XML

pub fn xml_escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

pub fn xml_escape_attr(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// XML for the SCE `<body>` element.
pub fn body_xml(text: &str) -> String {
    format!(
        "<body xmlns=\"jabber:client\">{}</body>",
        xml_escape_text(text)
    )
}

/// Builds a `<file-sharing xmlns='urn:xmpp:sfs:0'>` element.
#[allow(clippy::too_many_arguments)]
pub fn build_sfs_xml(
    id: &str,
    filename: &str,
    content_type: &str,
    size: u64,
    width: u32,
    height: u32,
    plain_sha256_b64: &str,
    encrypted: EncryptedSource<'_>,
) -> String {
    let mut xml = String::new();
    xml.push_str(&format!(
        "<file-sharing xmlns='{NS_SFS}' disposition='inline' id='{}'>",
        xml_escape_attr(id)
    ));
    xml.push_str(&format!("<file xmlns='{NS_FILE_METADATA}'>"));
    xml.push_str(&format!(
        "<hash xmlns='{NS_HASHES}' algo='sha-256'>{}</hash>",
        xml_escape_text(plain_sha256_b64)
    ));
    xml.push_str(&format!(
        "<media-type>{}</media-type>",
        xml_escape_text(content_type)
    ));
    xml.push_str(&format!("<name>{}</name>", xml_escape_text(filename)));
    xml.push_str(&format!("<size>{size}</size>"));
    if width > 0 && height > 0 {
        xml.push_str(&format!("<width>{width}</width><height>{height}</height>"));
    }
    xml.push_str("</file>");
    xml.push_str(&format!("<sources xmlns='{NS_SFS}'>"));
    xml.push_str(&format!(
        "<encrypted xmlns='{NS_ESFS}' cipher='{}'>",
        xml_escape_attr(encrypted.cipher)
    ));
    xml.push_str(&format!(
        "<key>{}</key><iv>{}</iv>",
        xml_escape_text(&B64.encode(encrypted.key)),
        xml_escape_text(&B64.encode(encrypted.iv))
    ));
    xml.push_str(&format!(
        "<hash xmlns='{NS_HASHES}' algo='sha-256'>{}</hash>",
        xml_escape_text(encrypted.cipher_sha256_b64)
    ));
    xml.push_str(&format!("<sources xmlns='{NS_SFS}'>"));
    xml.push_str(&format!(
        "<url-data xmlns='{NS_URL_DATA}' target='{}'/>",
        xml_escape_attr(encrypted.url)
    ));
    xml.push_str("</sources></encrypted>");
    xml.push_str("</sources></file-sharing>");
    xml
}

pub struct EncryptedSource<'a> {
    pub cipher: &'a str,
    pub key: &'a [u8],
    pub iv: &'a [u8],
    pub url: &'a str,
    pub cipher_sha256_b64: &'a str,
}

/// Builds a plaintext (unencrypted) SFS element with one URL source.
#[allow(clippy::too_many_arguments)]
pub fn build_plain_sfs_xml(
    id: &str,
    filename: &str,
    content_type: &str,
    size: u64,
    width: u32,
    height: u32,
    plain_sha256_b64: &str,
    url: &str,
) -> String {
    format!(
        "<file-sharing xmlns='{NS_SFS}' disposition='inline' id='{}'>\
         <file xmlns='{NS_FILE_METADATA}'>\
         <hash xmlns='{NS_HASHES}' algo='sha-256'>{}</hash>\
         <media-type>{}</media-type><name>{}</name><size>{size}</size>{}</file>\
         <sources xmlns='{NS_SFS}'><url-data xmlns='{NS_URL_DATA}' target='{}'/></sources>\
         </file-sharing>",
        xml_escape_attr(id),
        xml_escape_text(plain_sha256_b64),
        xml_escape_text(content_type),
        xml_escape_text(filename),
        if width > 0 && height > 0 {
            format!("<width>{width}</width><height>{height}</height>")
        } else {
            String::new()
        },
        xml_escape_attr(url)
    )
}

pub fn oob_xml(url: &str) -> String {
    format!(
        "<x xmlns='{NS_OOB}'><url>{}</url></x>",
        xml_escape_text(url)
    )
}

// --------------------------------------------------------------- MIME and names

pub fn mime_for(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let extension = lower.rsplit('.').next().unwrap_or("");
    let known = match extension {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "heic" => "image/heic",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "3gp" => "video/3gpp",
        "ogv" => "video/ogg",
        "mp3" => "audio/mpeg",
        "ogg" | "oga" => "audio/ogg",
        "opus" => "audio/opus",
        "m4a" => "audio/mp4",
        "wav" => "audio/wav",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "csv" => "text/csv",
        "json" => "application/json",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        "7z" => "application/x-7z-compressed",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "odt" => "application/vnd.oasis.opendocument.text",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    };
    known.to_owned()
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let cleaned: String = base.chars().filter(|c| !c.is_control()).take(200).collect();
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "file".into()
    } else {
        cleaned
    }
}

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap_or(0);
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap_or(0);
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn filename_from_url(url: &str) -> String {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let without_fragment = rest.split('#').next().unwrap_or(rest);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let last = without_query.rsplit('/').next().unwrap_or("");
    let decoded = percent_decode_path(last);
    sanitize_filename(&decoded)
}

pub fn new_attachment_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("xmpp-{}", hex::encode(bytes))
}

pub fn is_valid_attachment_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// --------------------------------------------------------------- image sizes

/// Reads width and height from common image headers (PNG, GIF, JPEG, WebP).
pub fn image_dimensions(bytes: &[u8], content_type: &str) -> Option<(u32, u32)> {
    let kind = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim();
    if bytes.len() >= 24 && bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        let w = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
        let h = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
        return (w > 0 && h > 0).then_some((w, h));
    }
    if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        let w = u16::from_le_bytes(bytes[6..8].try_into().ok()?) as u32;
        let h = u16::from_le_bytes(bytes[8..10].try_into().ok()?) as u32;
        return (w > 0 && h > 0).then_some((w, h));
    }
    if bytes.len() >= 4 && bytes.starts_with(&[0xFF, 0xD8]) {
        let mut i = 2;
        while i + 9 < bytes.len() {
            if bytes[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = bytes[i + 1];
            if marker == 0xFF {
                i += 1;
                continue;
            }
            if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0..=0xD7).contains(&marker)
            {
                i += 2;
                continue;
            }
            let len = u16::from_be_bytes(bytes[i + 2..i + 4].try_into().ok()?) as usize;
            if len < 2 {
                break;
            }
            let is_sof = matches!(
                marker,
                0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
            );
            if is_sof {
                let h = u16::from_be_bytes(bytes[i + 5..i + 7].try_into().ok()?) as u32;
                let w = u16::from_be_bytes(bytes[i + 7..i + 9].try_into().ok()?) as u32;
                return (w > 0 && h > 0).then_some((w, h));
            }
            i += 2 + len;
        }
        return None;
    }
    if kind == "image/webp"
        || (bytes.len() >= 16 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
    {
        if bytes.len() >= 30 && &bytes[12..16] == b"VP8X" {
            let w = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
            let h = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
            return (w > 0 && h > 0).then_some((w, h));
        }
    }
    None
}

// --------------------------------------------------------------- XML parsing

fn find_child<'a>(element: &'a Element, name: &str, ns: &str) -> Option<&'a Element> {
    element
        .children()
        .find(|child| child.name() == name && child.ns().as_str() == ns)
}

fn child_text(element: &Element, name: &str) -> Option<String> {
    element
        .children()
        .find(|child| child.name() == name)
        .map(|child| child.text().trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn child_u32(element: &Element, name: &str) -> Option<u32> {
    child_text(element, name).and_then(|text| text.parse().ok())
}

fn valid_sha256_b64(text: &str) -> bool {
    B64.decode(text.trim())
        .map(|bytes| bytes.len() == 32)
        .unwrap_or(false)
}

struct ParsedEncryptedSource {
    cipher: String,
    key: Vec<u8>,
    iv: Vec<u8>,
    hash_b64: Option<String>,
    url: String,
}

fn parse_encrypted_source(element: &Element) -> Option<ParsedEncryptedSource> {
    let cipher = element.attr("cipher")?.trim().to_owned();
    let key = B64.decode(child_text(element, "key")?).ok()?;
    let iv = B64.decode(child_text(element, "iv")?).ok()?;
    let hash_b64 = element
        .children()
        .find(|c| {
            c.name() == "hash" && c.ns().as_str() == NS_HASHES && c.attr("algo") == Some("sha-256")
        })
        .map(|hash| hash.text().trim().to_owned())
        .filter(|text| valid_sha256_b64(text));
    let sources = find_child(element, "sources", NS_SFS)?;
    let url = sources
        .children()
        .find(|c| c.name() == "url-data" && c.ns().as_str() == NS_URL_DATA)
        .and_then(|u| u.attr("target"))
        .map(str::trim)
        .filter(|u| !u.is_empty())?
        .to_owned();
    validate_attachment_url(&url).ok()?;
    Some(ParsedEncryptedSource {
        cipher,
        key,
        iv,
        hash_b64,
        url,
    })
}

fn parse_sfs_attachment(element: &Element) -> Option<ParsedAttachment> {
    let file = find_child(element, "file", NS_FILE_METADATA)?;
    let filename = child_text(file, "name")
        .map(|name| sanitize_filename(&name))
        .unwrap_or_else(|| "file".into());
    let media_type = child_text(file, "media-type").unwrap_or_else(|| mime_for(&filename));
    let size = child_text(file, "size")
        .and_then(|text| text.parse::<u64>().ok())
        .unwrap_or(0);
    let mut width = child_u32(file, "width").unwrap_or(0);
    let mut height = child_u32(file, "height").unwrap_or(0);
    if width == 0 || height == 0 {
        if let Some(dimension) = child_text(file, "dimension") {
            if let Some((w, h)) = dimension.split_once('x') {
                width = w.trim().parse().unwrap_or(0);
                height = h.trim().parse().unwrap_or(0);
            }
        }
    }
    let sha256_b64 = file
        .children()
        .find(|c| {
            c.name() == "hash" && c.ns().as_str() == NS_HASHES && c.attr("algo") == Some("sha-256")
        })
        .map(|hash| hash.text().trim().to_owned())
        .filter(|text| valid_sha256_b64(text));

    let sources = find_child(element, "sources", NS_SFS)?;
    let mut encrypted: Vec<ParsedEncryptedSource> = Vec::new();
    let mut plain_urls: Vec<String> = Vec::new();
    for source in sources.children() {
        match (source.name(), source.ns().as_str()) {
            ("url-data", NS_URL_DATA) => {
                if let Some(url) = source
                    .attr("target")
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .filter(|u| validate_attachment_url(u).is_ok())
                {
                    plain_urls.push(url.to_owned());
                }
            }
            ("encrypted", NS_ESFS) => {
                if let Some(parsed) = parse_encrypted_source(source) {
                    encrypted.push(parsed);
                }
            }
            _ => {}
        }
    }
    let selected = encrypted
        .iter()
        .find(|source| is_supported_cipher(&source.cipher))
        .or_else(|| encrypted.first());
    if let Some(source) = selected {
        // AES-256-CBC is unauthenticated. The sender-authenticated plaintext
        // SHA-256 hash is mandatory so tampered plaintext is always detected
        // after decryption. A ciphertext hash is optional (QXmpp/Kaidan does
        // not send one) and is checked when present.
        if source.cipher == CIPHER_AES256_CBC && sha256_b64.is_none() {
            return None;
        }
    }
    let (url, cipher, key, iv, encrypted_sha256_b64) = if let Some(source) = selected {
        (
            source.url.clone(),
            Some(source.cipher.clone()),
            Some(B64.encode(&source.key)),
            Some(B64.encode(&source.iv)),
            source.hash_b64.clone(),
        )
    } else if let Some(url) = plain_urls.into_iter().next() {
        (url, None, None, None, None)
    } else {
        return None;
    };

    let id = new_attachment_id();
    let record = AttachmentRecord {
        id: id.clone(),
        url,
        content_type: media_type.clone(),
        filename: filename.clone(),
        size,
        width,
        height,
        cipher,
        key_b64: key,
        iv_b64: iv,
        sha256_b64,
        encrypted_sha256_b64,
    };
    Some(ParsedAttachment {
        record,
        meta: IncomingAttachment {
            id,
            content_type: media_type,
            filename,
            size,
            width,
            height,
        },
    })
}

fn attachment_from_aesgcm(parsed: AesGcmUrl) -> ParsedAttachment {
    let filename = filename_from_url(&parsed.url);
    let content_type = mime_for(&filename);
    let id = new_attachment_id();
    let record = AttachmentRecord {
        id: id.clone(),
        url: parsed.url,
        content_type: content_type.clone(),
        filename: filename.clone(),
        size: 0,
        width: 0,
        height: 0,
        cipher: Some(CIPHER_AES256_GCM.to_owned()),
        key_b64: Some(B64.encode(&parsed.key)),
        iv_b64: Some(B64.encode(&parsed.iv)),
        sha256_b64: None,
        encrypted_sha256_b64: None,
    };
    ParsedAttachment {
        record,
        meta: IncomingAttachment {
            id,
            content_type,
            filename,
            size: 0,
            width: 0,
            height: 0,
        },
    }
}

fn attachment_url_variants(records: &[ParsedAttachment]) -> Vec<String> {
    let mut urls = Vec::new();
    for attachment in records {
        let record = &attachment.record;
        urls.push(record.url.clone());
        if record.cipher.as_deref() == Some(CIPHER_AES256_GCM) {
            if let (Some(key), Some(iv)) = (&record.key_b64, &record.iv_b64) {
                if let (Ok(key), Ok(iv)) = (B64.decode(key), B64.decode(iv)) {
                    if let Ok(aesgcm) = aesgcm_url_from(&record.url, &key, &iv) {
                        urls.push(aesgcm);
                    }
                }
            }
        }
    }
    urls
}

/// Parses the XML inside an SCE `<content>` element (or a plaintext message
/// assembled into the same shape).
pub fn parse_content(content: &str) -> ParsedContent {
    let wrapped = format!("<root xmlns='urn:xmpp:sce:1'>{content}</root>");
    let Ok(root) = Element::from_str(&wrapped) else {
        eprintln!("corvus-xmpp: cannot parse attachment content");
        return ParsedContent::default();
    };
    let mut body = String::new();
    let mut attachments: Vec<ParsedAttachment> = Vec::new();
    let mut oob_urls: Vec<String> = Vec::new();
    let mut sfs_fallback = false;
    for child in root.children() {
        match (child.name(), child.ns().as_str()) {
            ("body", _) => {
                if body.is_empty() {
                    body = child.text();
                }
            }
            ("file-sharing", NS_SFS) => {
                if let Some(attachment) = parse_sfs_attachment(child) {
                    attachments.push(attachment);
                }
            }
            ("x", NS_OOB) => {
                for url in child.children() {
                    if url.name() == "url" {
                        let text = url.text().trim().to_owned();
                        if !text.is_empty() {
                            oob_urls.push(text);
                        }
                    }
                }
            }
            ("fallback", NS_FALLBACK) => {
                if child.attr("for") == Some(NS_SFS) {
                    sfs_fallback = true;
                }
            }
            _ => {}
        }
    }

    if attachments.is_empty() {
        if let Some(url) = oob_urls.iter().find(|url| url.starts_with("aesgcm://")) {
            if let Some(parsed) = parse_aesgcm_url(url) {
                attachments.push(attachment_from_aesgcm(parsed));
            }
        }
    }
    if attachments.is_empty() {
        let trimmed = body.trim();
        if trimmed.starts_with("aesgcm://") {
            let first = trimmed.split_whitespace().next().unwrap_or("");
            if let Some(parsed) = parse_aesgcm_url(first) {
                attachments.push(attachment_from_aesgcm(parsed));
                body.clear();
            }
        }
    }
    if attachments.is_empty() {
        if sfs_fallback {
            return ParsedContent {
                body: String::new(),
                attachments: Vec::new(),
                dropped: true,
            };
        }
    } else {
        let urls = attachment_url_variants(&attachments);
        let trimmed = body.trim();
        if urls.iter().any(|url| url == trimmed) {
            body.clear();
        }
    }

    ParsedContent {
        body,
        attachments,
        dropped: false,
    }
}

/// Parses content and stores the metadata of every attachment in the account
/// directory. Returns the visible text, the attachment metadata for the
/// envelope and whether the message is a dropped fallback.
pub fn parse_and_store(account: &str, content: &str) -> (String, Vec<IncomingAttachment>, bool) {
    let parsed = parse_content(content);
    if parsed.dropped {
        return (String::new(), Vec::new(), true);
    }
    let mut metas = Vec::new();
    for attachment in parsed
        .attachments
        .into_iter()
        .take(MAX_ATTACHMENTS_PER_MESSAGE)
    {
        match store_record(account, &attachment.record) {
            Ok(()) => metas.push(attachment.meta),
            Err(e) => eprintln!("corvus-xmpp: cannot store attachment metadata: {e}"),
        }
    }
    (parsed.body, metas, false)
}

fn store_record(account: &str, record: &AttachmentRecord) -> Result<(), String> {
    accounts::create_attachments_dir(account)
        .map_err(|e| format!("cannot create the attachment directory: {e}"))?;
    prune_attachment_records(account, MAX_STORED_ATTACHMENTS.saturating_sub(1))?;
    let json = serde_json::to_vec_pretty(record)
        .map_err(|e| format!("cannot encode the attachment metadata: {e}"))?;
    let meta_path = accounts::attachment_meta_path(account, &record.id)?;
    accounts::write_private(&meta_path, &json)
        .map_err(|e| format!("cannot store the attachment metadata: {e}"))
}

/// Keeps the number of stored attachment records bounded. Attacker supplied
/// messages must not grow the account directory without limit.
fn prune_attachment_records(account: &str, max_keep: usize) -> Result<(), String> {
    let dir = accounts::attachments_dir(account)?;
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot read the attachment directory: {error}")),
    };
    let mut files: Vec<(SystemTime, PathBuf)> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .map(|path| {
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            (modified, path)
        })
        .collect();
    if files.len() <= max_keep {
        return Ok(());
    }
    files.sort_by_key(|(modified, path)| (*modified, path.clone()));
    let remove_count = files.len() - max_keep;
    for (_, path) in files.into_iter().take(remove_count) {
        if let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) {
            let _ = std::fs::remove_file(dir.join(format!("{stem}.bin")));
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot prune old attachment metadata: {error}"));
            }
        }
    }
    Ok(())
}

// --------------------------------------------------------------- XEP-0363 IQ

pub fn parse_disco_info(xml: &str) -> Result<DiscoInfo, String> {
    let element = Element::from_str(xml).map_err(|e| format!("invalid disco#info: {e}"))?;
    if element.name() != "query" || element.ns().as_str() != NS_DISCO_INFO {
        return Err("not a disco#info query".into());
    }
    let upload = element.children().any(|child| {
        child.name() == "feature"
            && child.ns().as_str() == NS_DISCO_INFO
            && child.attr("var") == Some(NS_UPLOAD)
    });
    let conference = element.children().any(|child| {
        child.name() == "identity"
            && child.ns().as_str() == NS_DISCO_INFO
            && child.attr("category") == Some("conference")
            && child.attr("type") == Some("text")
    });
    let mut max_file_size = None;
    for form in element.children() {
        if form.name() != "x" || form.ns().as_str() != NS_XDATA {
            continue;
        }
        for field in form.children() {
            if field.name() != "field" || field.attr("var") != Some("max-file-size") {
                continue;
            }
            if let Some(value) = field.children().find(|c| c.name() == "value") {
                if let Ok(parsed) = value.text().trim().parse::<u64>() {
                    max_file_size = Some(parsed);
                }
            }
        }
    }
    Ok(DiscoInfo {
        upload,
        max_file_size,
        conference,
    })
}

pub fn parse_disco_items(xml: &str) -> Result<Vec<String>, String> {
    let element = Element::from_str(xml).map_err(|e| format!("invalid disco#items: {e}"))?;
    if element.name() != "query" || element.ns().as_str() != NS_DISCO_ITEMS {
        return Err("not a disco#items query".into());
    }
    Ok(element
        .children()
        .filter(|child| child.name() == "item" && child.ns().as_str() == NS_DISCO_ITEMS)
        .filter_map(|child| child.attr("jid").map(str::trim).map(str::to_owned))
        .filter(|jid| !jid.is_empty())
        .collect())
}

/// Parses a disco#items answer from a MUC service into room JIDs and names.
pub fn parse_disco_rooms(xml: &str) -> Result<Vec<DiscoRoom>, String> {
    let element = Element::from_str(xml).map_err(|e| format!("invalid disco#items: {e}"))?;
    if element.name() != "query" || element.ns().as_str() != NS_DISCO_ITEMS {
        return Err("not a disco#items query".into());
    }
    Ok(element
        .children()
        .filter(|child| child.name() == "item" && child.ns().as_str() == NS_DISCO_ITEMS)
        .filter_map(|child| {
            let jid = child
                .attr("jid")
                .map(str::trim)
                .filter(|jid| !jid.is_empty())?;
            let name = child.attr("name").map(str::trim).unwrap_or("").to_owned();
            Some(DiscoRoom {
                jid: jid.to_owned(),
                name,
            })
        })
        .collect())
}

pub fn parse_slot_xml(xml: &str) -> Result<UploadSlot, String> {
    let element = Element::from_str(xml).map_err(|e| format!("invalid upload slot: {e}"))?;
    if element.name() != "slot" || element.ns().as_str() != NS_UPLOAD {
        return Err("not an upload slot".into());
    }
    let put = find_child(&element, "put", NS_UPLOAD).ok_or("the upload slot has no put URL")?;
    let get = find_child(&element, "get", NS_UPLOAD).ok_or("the upload slot has no get URL")?;
    let put_url = put.attr("url").ok_or("the upload slot put has no URL")?;
    let get_url = get.attr("url").ok_or("the upload slot get has no URL")?;
    validate_attachment_url(put_url)?;
    validate_attachment_url(get_url)?;
    let mut headers = Vec::new();
    for header in put.children() {
        if header.name() != "header" || header.ns().as_str() != NS_UPLOAD {
            continue;
        }
        let name = header.attr("name").unwrap_or("").trim();
        let value = header.text();
        if !name.is_empty() {
            headers.push((name.to_owned(), value));
        }
    }
    Ok(UploadSlot {
        put_url: put_url.to_owned(),
        get_url: get_url.to_owned(),
        headers,
    })
}

pub fn slot_request_xml(filename: &str, size: u64, content_type: &str) -> String {
    format!(
        "<request xmlns='{NS_UPLOAD}' filename='{}' size='{size}' content-type='{}'/>",
        xml_escape_attr(filename),
        xml_escape_attr(content_type)
    )
}

fn http_agent(timeout: Duration) -> Result<ureq::Agent, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    Ok(ureq::Agent::with_parts(
        config,
        ureq::unversioned::transport::DefaultConnector::default(),
        PublicOnlyResolver::default(),
    ))
}

pub fn http_put(
    url: &str,
    headers: &[(String, String)],
    content_type: &str,
    bytes: &[u8],
) -> Result<(), String> {
    let target = validate_attachment_url(url)?;
    let agent = http_agent(Duration::from_secs(120))?;
    let mut request = agent
        .put(target.as_str())
        .header("Content-Type", content_type);
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "content-type" | "content-length" | "host") {
            continue;
        }
        request = request.header(name.as_str(), value.as_str());
    }
    let response = request
        .send(bytes)
        .map_err(|e| format!("cannot upload the attachment: {e}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "the upload server answered with HTTP {}",
            response.status()
        ));
    }
    Ok(())
}

pub fn download_bytes(url: &str) -> Result<Vec<u8>, String> {
    let agent = http_agent(Duration::from_secs(120))?;
    let mut current = validate_attachment_url(url)?;
    for redirects in 0..=MAX_ATTACHMENT_REDIRECTS {
        let mut response = agent
            .get(current.as_str())
            .call()
            .map_err(|e| format!("cannot download the attachment: {e}"))?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects == MAX_ATTACHMENT_REDIRECTS {
                return Err("too many redirects while downloading the attachment".into());
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or("the attachment redirect has no location")?;
            let next = current
                .join(location)
                .map_err(|e| format!("invalid attachment redirect: {e}"))?;
            current = validate_attachment_url(next.as_str())?;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!("the attachment server answered with HTTP {status}"));
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(DOWNLOAD_LIMIT)
            .read_to_vec()
            .map_err(|e| format!("cannot read the attachment download: {e}"))?;
        if bytes.len() as u64 > DOWNLOAD_LIMIT {
            return Err("the attachment is too large".into());
        }
        return Ok(bytes);
    }
    Err("too many redirects while downloading the attachment".into())
}

// ------------------------------------------------------------- local storage

/// Downloads (if needed), decrypts, verifies and caches one attachment.
pub fn load_attachment(account: &str, id: &str) -> Result<Vec<u8>, String> {
    if !is_valid_attachment_id(id) {
        return Err(format!("not a valid attachment id {id:?}"));
    }
    let cache_path = accounts::attachment_cache_path(account, id)?;
    if cache_path.is_file() {
        return std::fs::read(&cache_path)
            .map_err(|e| format!("cannot read the cached attachment: {e}"));
    }
    let meta_path = accounts::attachment_meta_path(account, id)?;
    let text =
        std::fs::read_to_string(&meta_path).map_err(|e| format!("unknown attachment {id}: {e}"))?;
    let record: AttachmentRecord = serde_json::from_str(&text)
        .map_err(|e| format!("the attachment metadata is damaged: {e}"))?;
    if record.cipher.as_deref() == Some(CIPHER_AES256_CBC) && record.sha256_b64.is_none() {
        return Err("the AES-256-CBC attachment has no plaintext integrity hash".into());
    }
    let ciphertext = download_bytes(&record.url)?;
    if let Some(hash) = &record.encrypted_sha256_b64 {
        verify_sha256(&ciphertext, hash)
            .map_err(|e| format!("the encrypted attachment is damaged: {e}"))?;
    }
    let plain = match &record.cipher {
        Some(cipher) => {
            let key = decode_record_field(record.key_b64.as_deref(), "key")?;
            let iv = decode_record_field(record.iv_b64.as_deref(), "iv")?;
            decrypt_payload(cipher, &key, &iv, &ciphertext)?
        }
        None => ciphertext,
    };
    if record.size > 0 && plain.len() as u64 != record.size {
        return Err(format!(
            "the attachment size does not match ({} instead of {})",
            plain.len(),
            record.size
        ));
    }
    if plain.len() > MAX_ATTACHMENT_BYTES {
        return Err("the attachment is too large".into());
    }
    if let Some(hash) = &record.sha256_b64 {
        verify_sha256(&plain, hash).map_err(|e| format!("the attachment is damaged: {e}"))?;
    }
    accounts::create_attachments_dir(account)
        .map_err(|e| format!("cannot create the attachment directory: {e}"))?;
    accounts::write_private(&cache_path, &plain)
        .map_err(|e| format!("cannot cache the attachment: {e}"))?;
    Ok(plain)
}

fn decode_record_field(value: Option<&str>, name: &str) -> Result<Vec<u8>, String> {
    let text = value.ok_or_else(|| format!("the attachment metadata has no {name}"))?;
    B64.decode(text.trim())
        .map_err(|e| format!("the attachment {name} is invalid: {e}"))
}

/// Removes the stored metadata and cached bytes of one attachment.
pub fn delete_attachment(account: &str, id: &str) -> Result<(), String> {
    if !is_valid_attachment_id(id) {
        return Err(format!("not a valid attachment id {id:?}"));
    }
    for path in [
        accounts::attachment_meta_path(account, id)?,
        accounts::attachment_cache_path(account, id)?,
    ] {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot delete the attachment: {error}")),
        }
    }
    Ok(())
}

/// Builds the SFS and OOB XML for an uploaded attachment.
#[allow(clippy::too_many_arguments)]
pub fn prepared_attachment(
    filename: &str,
    content_type: &str,
    plain: &[u8],
    width: u32,
    height: u32,
    url: &str,
    encryption: Option<EncryptionMaterial<'_>>,
) -> PreparedAttachment {
    let id = new_attachment_id();
    let plain_hash = sha256_b64(plain);
    let (sfs_xml, aesgcm_url) = match encryption {
        Some(encryption) => {
            let xml = build_sfs_xml(
                &id,
                filename,
                content_type,
                plain.len() as u64,
                width,
                height,
                &plain_hash,
                EncryptedSource {
                    cipher: encryption.cipher,
                    key: encryption.key,
                    iv: encryption.iv,
                    url,
                    cipher_sha256_b64: encryption.ciphertext_sha256_b64,
                },
            );
            (xml, Some(encryption.aesgcm_url.to_owned()))
        }
        None => {
            let xml = build_plain_sfs_xml(
                &id,
                filename,
                content_type,
                plain.len() as u64,
                width,
                height,
                &plain_hash,
                url,
            );
            (xml, None)
        }
    };
    PreparedAttachment {
        url: url.to_owned(),
        aesgcm_url,
        sfs_xml,
    }
}

pub struct EncryptionMaterial<'a> {
    pub cipher: &'a str,
    pub key: &'a [u8],
    pub iv: &'a [u8],
    pub ciphertext_sha256_b64: &'a str,
    pub aesgcm_url: &'a str,
}

/// Reads file metadata for an outbound attachment path.
pub fn local_file_info(path: &str) -> Result<(String, String), String> {
    let path_ref = Path::new(path);
    let filename = path_ref
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .map(|name| sanitize_filename(&name))
        .ok_or_else(|| format!("not a file: {path}"))?;
    let content_type = mime_for(&filename);
    Ok((filename, content_type))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_gcm() -> ([u8; 32], [u8; 12]) {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        for (i, b) in iv.iter_mut().enumerate() {
            *b = (0x10 + i) as u8;
        }
        (key, iv)
    }

    #[test]
    fn gcm_roundtrip_and_tag() {
        let (key, iv) = fixed_gcm();
        let plain = b"hello attachment";
        let ciphertext = encrypt_gcm(plain, &key, &iv).expect("encrypt");
        assert_eq!(ciphertext.len(), plain.len() + 16);
        assert_eq!(
            decrypt_payload(CIPHER_AES256_GCM, &key, &iv, &ciphertext).expect("decrypt"),
            plain
        );
        let mut wrong = key;
        wrong[0] ^= 1;
        assert!(decrypt_payload(CIPHER_AES256_GCM, &wrong, &iv, &ciphertext).is_err());
        let mut damaged = ciphertext.clone();
        damaged[0] ^= 1;
        assert!(decrypt_payload(CIPHER_AES256_GCM, &key, &iv, &damaged).is_err());
    }

    #[test]
    fn cbc_pkcs7_roundtrip_accepts_qxmpp_32_byte_iv() {
        let key = [7u8; 32];
        let iv = [9u8; 16];
        let plain = b"hello cbc attachment";
        let ciphertext = encrypt_cbc(plain, &key, &iv).expect("encrypt");
        assert_eq!(
            decrypt_payload(CIPHER_AES256_CBC, &key, &iv, &ciphertext).expect("decrypt"),
            plain
        );
        // QXmpp generates a 32-byte IV for AES-256-CBC; OpenSSL/QCA use its
        // first 16 bytes, so a 32-byte IV must decrypt the same ciphertext.
        let mut iv32 = [0u8; 32];
        iv32[..16].copy_from_slice(&iv);
        iv32[16..].fill(0xA5);
        assert_eq!(
            decrypt_payload(CIPHER_AES256_CBC, &key, &iv32, &ciphertext).expect("decrypt"),
            plain
        );
        let mut wrong = iv32;
        wrong[0] ^= 1;
        assert_ne!(
            decrypt_payload(CIPHER_AES256_CBC, &key, &wrong, &ciphertext).expect("decrypt"),
            plain
        );
    }

    #[test]
    fn aesgcm_urls_roundtrip_and_reject_bad_input() {
        let (key, iv) = fixed_gcm();
        let url = "https://upload.example.org/abc/photo.jpg";
        let aesgcm = aesgcm_url_from(url, &key, &iv).expect("aesgcm url");
        assert!(aesgcm.starts_with("aesgcm://upload.example.org/abc/photo.jpg#"));
        let fragment = aesgcm.split_once('#').expect("fragment").1;
        assert_eq!(fragment.len(), 88);
        let parsed = parse_aesgcm_url(&aesgcm).expect("parse");
        assert_eq!(parsed.url, url);
        assert_eq!(parsed.key, key);
        assert_eq!(parsed.iv, iv);
        assert!(parse_aesgcm_url("aesgcm://host/path").is_none());
        assert!(parse_aesgcm_url(&format!("aesgcm://host/path#{}", "z".repeat(88))).is_none());
        assert!(aesgcm_url_from("ftp://host/file", &key, &iv).is_err());
    }

    fn sample_sfs() -> String {
        let (key, iv) = fixed_gcm();
        build_sfs_xml(
            "att-1",
            "photo.jpg",
            "image/jpeg",
            3,
            640,
            480,
            &sha256_b64(b"abc"),
            EncryptedSource {
                cipher: CIPHER_AES256_GCM,
                key: &key,
                iv: &iv,
                url: "https://upload.example.org/f/abc",
                cipher_sha256_b64: &sha256_b64(b"xyz"),
            },
        )
    }

    #[test]
    fn sfs_roundtrip_parses_metadata_and_keys() {
        let content = format!("{}<body xmlns='jabber:client'>caption</body>", sample_sfs());
        let parsed = parse_content(&content);
        assert!(!parsed.dropped);
        assert_eq!(parsed.body, "caption");
        assert_eq!(parsed.attachments.len(), 1);
        let attachment = &parsed.attachments[0];
        assert_eq!(attachment.meta.filename, "photo.jpg");
        assert_eq!(attachment.meta.content_type, "image/jpeg");
        assert_eq!(attachment.meta.size, 3);
        assert_eq!(attachment.meta.width, 640);
        assert_eq!(attachment.meta.height, 480);
        assert_eq!(attachment.record.url, "https://upload.example.org/f/abc");
        assert_eq!(attachment.record.cipher.as_deref(), Some(CIPHER_AES256_GCM));
        let (key, iv) = fixed_gcm();
        assert_eq!(
            B64.decode(attachment.record.key_b64.clone().unwrap())
                .unwrap(),
            key
        );
        assert_eq!(
            B64.decode(attachment.record.iv_b64.clone().unwrap())
                .unwrap(),
            iv
        );
    }

    #[test]
    fn plaintext_sfs_and_oob_parsing() {
        let xml = build_plain_sfs_xml(
            "att-2",
            "notes.txt",
            "text/plain",
            5,
            0,
            0,
            &sha256_b64(b"hello"),
            "https://upload.example.org/f/notes.txt",
        );
        let parsed = parse_content(&xml);
        assert_eq!(parsed.attachments.len(), 1);
        assert!(parsed.attachments[0].record.cipher.is_none());
        assert_eq!(parsed.attachments[0].meta.filename, "notes.txt");

        let (key, iv) = fixed_gcm();
        let aesgcm = aesgcm_url_from("https://upload.example.org/f/a.png", &key, &iv).unwrap();
        let content = format!(
            "<x xmlns='jabber:x:oob'><url>{}</url></x>",
            xml_escape_text(&aesgcm)
        );
        let parsed = parse_content(&content);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].meta.filename, "a.png");
        assert_eq!(parsed.attachments[0].meta.content_type, "image/png");
    }

    #[test]
    fn aesgcm_body_becomes_attachment_and_hides_url() {
        let (key, iv) = fixed_gcm();
        let aesgcm = aesgcm_url_from("https://upload.example.org/f/a.png", &key, &iv).unwrap();
        let content = body_xml(&aesgcm);
        let parsed = parse_content(&content);
        assert_eq!(parsed.attachments.len(), 1);
        assert!(parsed.body.is_empty());
    }

    #[test]
    fn fallback_only_messages_are_dropped() {
        let content = "<body xmlns='jabber:client'>https://upload.example.org/f/a</body>\
                       <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:sfs:0'/>";
        let parsed = parse_content(content);
        assert!(parsed.dropped);
        assert!(parsed.attachments.is_empty());
    }

    #[test]
    fn body_matching_the_source_url_is_hidden() {
        let content = format!(
            "{}<body xmlns='jabber:client'>https://upload.example.org/f/abc</body>",
            sample_sfs()
        );
        let parsed = parse_content(&content);
        assert_eq!(parsed.attachments.len(), 1);
        assert!(parsed.body.is_empty());
    }

    #[test]
    fn disco_and_slot_xml_are_parsed() {
        let info = parse_disco_info(
            "<query xmlns='http://jabber.org/protocol/disco#info'>\
             <feature var='urn:xmpp:http:upload:0'/>\
             <x xmlns='jabber:x:data' type='result'>\
             <field var='max-file-size'><value>10485760</value></field>\
             </x></query>",
        )
        .expect("disco");
        assert!(info.upload);
        assert_eq!(info.max_file_size, Some(10_485_760));
        assert!(
            !parse_disco_info("<query xmlns='http://jabber.org/protocol/disco#info'/>")
                .unwrap()
                .upload
        );

        let items = parse_disco_items(
            "<query xmlns='http://jabber.org/protocol/disco#items'>\
             <item jid='upload.example.org'/></query>",
        )
        .unwrap();
        assert_eq!(items, vec!["upload.example.org".to_string()]);

        let rooms = parse_disco_rooms(
            "<query xmlns='http://jabber.org/protocol/disco#items'>\
             <item jid='chat@conference.example.org' name='Chat'/>\
             <item jid='news@conference.example.org'/></query>",
        )
        .unwrap();
        assert_eq!(
            rooms,
            vec![
                DiscoRoom {
                    jid: "chat@conference.example.org".into(),
                    name: "Chat".into(),
                },
                DiscoRoom {
                    jid: "news@conference.example.org".into(),
                    name: String::new(),
                }
            ]
        );
        let conference = parse_disco_info(
            "<query xmlns='http://jabber.org/protocol/disco#info'>\
             <identity category='conference' type='text' name='Conference'/>\
             </query>",
        )
        .unwrap();
        assert!(conference.conference);

        let slot = parse_slot_xml(
            "<slot xmlns='urn:xmpp:http:upload:0'>\
             <put url='https://upload.example.org/put/1'>\
             <header name='Authorization'>Bearer x</header></put>\
             <get url='https://upload.example.org/f/1'/></slot>",
        )
        .expect("slot");
        assert_eq!(slot.put_url, "https://upload.example.org/put/1");
        assert_eq!(slot.get_url, "https://upload.example.org/f/1");
        assert_eq!(
            slot.headers,
            vec![("Authorization".to_string(), "Bearer x".to_string())]
        );
    }

    #[test]
    fn png_and_gif_dimensions_are_read() {
        let mut png = vec![0u8; 24];
        png[..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        png[16..20].copy_from_slice(&320u32.to_be_bytes());
        png[20..24].copy_from_slice(&200u32.to_be_bytes());
        assert_eq!(image_dimensions(&png, "image/png"), Some((320, 200)));
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&[10, 0, 20, 0]);
        assert_eq!(image_dimensions(&gif, "image/gif"), Some((10, 20)));
    }

    #[test]
    fn percent_decoding_never_panics_on_unicode() {
        assert_eq!(percent_decode_path("%€"), "%€");
        assert_eq!(percent_decode_path("%C3%A9"), "é");
        assert_eq!(percent_decode_path("a%2"), "a%2");
        assert_eq!(percent_decode_path("%zz"), "%zz");
    }

    #[test]
    fn attachment_urls_must_be_public_https() {
        assert!(validate_attachment_url("https://upload.example.org/f/a").is_ok());
        for bad in [
            "http://upload.example.org/f/a",
            "https://localhost/f/a",
            "https://127.0.0.1/f/a",
            "https://10.0.0.1/f/a",
            "https://192.168.1.1/f/a",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/f/a",
            "https://[::]/f/a",
            "https://[::ffff:127.0.0.1]/f/a",
            "https://[::192.168.1.1]/f/a",
            "https://[64:ff9b::a9fe:a9fe]/f/a",
            "https://[64:ff9b:1::1]/f/a",
            "https://[100::1]/f/a",
            "https://[2001::1]/f/a",
            "https://[2001:2::1]/f/a",
            "https://[2001:10::1]/f/a",
            "https://[2001:db8::1]/f/a",
            "https://[2002:c0a8:101::1]/f/a",
            "https://[fec0::1]/f/a",
            "https://[fe80::1]/f/a",
            "https://[fc00::1]/f/a",
            "https://[ff02::1]/f/a",
            "https://user:pass@upload.example.org/f/a",
            "aesgcm://upload.example.org/f/a#0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(validate_attachment_url(bad).is_err(), "must reject {bad}");
        }
        assert!(parse_aesgcm_url(&format!("aesgcm://127.0.0.1/f/a#{}", "00".repeat(44))).is_none());
    }

    #[test]
    fn upload_slots_reject_insecure_urls() {
        let slot = "<slot xmlns='urn:xmpp:http:upload:0'>\
             <put url='http://127.0.0.1/put/1'/>\
             <get url='https://upload.example.org/f/1'/></slot>";
        assert!(parse_slot_xml(slot).is_err());
        let slot = "<slot xmlns='urn:xmpp:http:upload:0'>\
             <put url='https://upload.example.org/put/1'/>\
             <get url='https://192.168.0.1/f/1'/></slot>";
        assert!(parse_slot_xml(slot).is_err());
    }

    #[test]
    fn cbc_sfs_requires_plaintext_hash_and_checks_optional_ciphertext_hash() {
        let key = [7u8; 32];
        let block_iv = [9u8; 16];
        let ciphertext = encrypt_cbc(b"secret", &key, &block_iv).expect("encrypt");
        let mut iv = [0u8; 32];
        iv[..16].copy_from_slice(&block_iv);
        iv[16..].fill(0xA5);
        let build = |plain_hash: &str, cipher_hash: &str| {
            let hash = if cipher_hash.is_empty() {
                String::new()
            } else {
                format!("<hash xmlns='{NS_HASHES}' algo='sha-256'>{cipher_hash}</hash>")
            };
            format!(
                "<file-sharing xmlns='{NS_SFS}' disposition='inline'>\
                 <file xmlns='{NS_FILE_METADATA}'>\
                 <hash xmlns='{NS_HASHES}' algo='sha-256'>{plain_hash}</hash>\
                 <media-type>application/octet-stream</media-type><name>file.bin</name><size>6</size></file>\
                 <sources xmlns='{NS_SFS}'><encrypted xmlns='{NS_ESFS}' cipher='{CIPHER_AES256_CBC}'>\
                 <key>{}</key><iv>{}</iv>{hash}\
                 <sources xmlns='{NS_SFS}'><url-data xmlns='{NS_URL_DATA}' target='https://upload.example.org/f/cbc'/></sources>\
                 </encrypted></sources></file-sharing>",
                B64.encode(key),
                B64.encode(iv),
            )
        };
        let plain_hash = sha256_b64(b"secret");
        let good_hash = sha256_b64(&ciphertext);
        let parsed = parse_content(&build(&plain_hash, &good_hash));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].record.encrypted_sha256_b64.as_deref(),
            Some(good_hash.as_str())
        );
        // QXmpp/Kaidan omits the ciphertext hash; the plaintext hash is still
        // required and verifies the decrypted bytes.
        let parsed = parse_content(&build(&plain_hash, ""));
        assert_eq!(parsed.attachments.len(), 1);
        assert!(parsed.attachments[0].record.encrypted_sha256_b64.is_none());
        assert_eq!(
            parsed.attachments[0].record.sha256_b64.as_deref(),
            Some(plain_hash.as_str())
        );
        // A malformed ciphertext hash is ignored; the plaintext hash remains.
        let parsed = parse_content(&build(&plain_hash, "not-a-hash"));
        assert_eq!(parsed.attachments.len(), 1);
        assert!(parsed.attachments[0].record.encrypted_sha256_b64.is_none());
        // Missing plaintext hash: attachment must be dropped.
        assert!(parse_content(&build("", &good_hash)).attachments.is_empty());
    }
}
