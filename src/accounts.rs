//! Where corvus-xmpp keeps its accounts on disk and what one account remembers.
//!
//! One account is one bare Jabber ID (`alice@example.org`). Each account owns
//! one directory whose name is an opaque hash of the account id, so backups and
//! directory listings do not repeat who the user talks to. The real JID and the
//! login live inside. The OMEMO session store is `omemo.sqlite` in the same
//! directory.

use crate::secrets::{self, Crypto, Purpose};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// `<data>/corvus-xmpp`, following the XDG base directory rules the Qt side
/// uses for its own history. `CORVUS_XMPP_DATA_DIR` overrides it (used by tests
/// and unusual setups). There is no shared temporary-directory fallback: a
/// world-writable path must never hold account data or private keys.
pub fn root() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("CORVUS_XMPP_DATA_DIR") {
        let path = PathBuf::from(dir);
        if !path.as_os_str().is_empty() {
            return Ok(path);
        }
    }
    if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
        let path = PathBuf::from(data);
        if !path.as_os_str().is_empty() {
            return Ok(path.join("corvus-xmpp"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let path = PathBuf::from(home);
        if !path.as_os_str().is_empty() {
            return Ok(path.join(".local/share/corvus-xmpp"));
        }
    }
    Err(
        "cannot find a private data directory: set CORVUS_XMPP_DATA_DIR, XDG_DATA_HOME or HOME"
            .into(),
    )
}

/// A stable, opaque directory name for one account id.
pub fn directory_name(account: &str) -> String {
    // FNV-1a, 64 bit: short, dependency-free and stable across releases.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in account.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn account_dir_in(root: &Path, account: &str) -> PathBuf {
    root.join("accounts").join(directory_name(account))
}

/// The directory of one account, whether or not it exists yet.
pub fn account_dir(account: &str) -> Result<PathBuf, String> {
    Ok(account_dir_in(&root()?, account))
}

/// Creates the data directory with owner-only permissions, so the keyring and
/// the accounts stay private. An existing directory made by an older version
/// may still be readable by others; tighten it here as well.
pub(crate) fn ensure_root() -> Result<PathBuf, String> {
    let root = root()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .map_err(|e| format!("cannot create the data directory: {e}"))?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot protect the data directory: {e}"))?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(&root).map_err(|e| format!("cannot create the data directory: {e}"))?;
    Ok(root)
}

/// The SQLite store for OMEMO identities, sessions and trust.
pub fn omemo_store_path(account: &str) -> Result<PathBuf, String> {
    Ok(account_dir(account)?.join("omemo.sqlite"))
}

/// Directory with attachment metadata and downloaded copies of one account.
pub fn attachments_dir(account: &str) -> Result<PathBuf, String> {
    Ok(account_dir(account)?.join("attachments"))
}

/// Metadata JSON of one attachment (`attachments/<id>.json`).
pub fn attachment_meta_path(account: &str, id: &str) -> Result<PathBuf, String> {
    Ok(attachments_dir(account)?.join(format!("{id}.json")))
}

/// Decrypted attachment copy (`attachments/<id>.bin`).
pub fn attachment_cache_path(account: &str, id: &str) -> Result<PathBuf, String> {
    Ok(attachments_dir(account)?.join(format!("{id}.bin")))
}

pub fn create_account_dir(account: &str) -> Result<(), String> {
    create_account_dir_in(&root()?, account)
}

#[cfg(unix)]
fn create_account_dir_in(root: &Path, account: &str) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = account_dir_in(root, account);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create the account directory: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot protect the account directory: {e}"))
}

#[cfg(not(unix))]
fn create_account_dir_in(root: &Path, account: &str) -> Result<(), String> {
    let dir = account_dir_in(root, account);
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create the account directory: {e}"))
}

#[cfg(unix)]
pub fn create_attachments_dir(account: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    create_account_dir(account)?;
    let dir = attachments_dir(account)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create the attachment directory: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot protect the attachment directory: {e}"))?;
    Ok(dir)
}

#[cfg(not(unix))]
pub fn create_attachments_dir(account: &str) -> Result<PathBuf, String> {
    create_account_dir(account)?;
    let dir = attachments_dir(account)?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create the attachment directory: {e}"))?;
    Ok(dir)
}

/// Atomic write, owner-only on Unix. The config holds the password and
/// attachment metadata holds decryption keys, so the file must not be
/// readable by other local users even briefly.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic(path, bytes)
}

#[cfg(unix)]
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}

#[cfg(not(unix))]
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

/// The configuration of one account. `account` is the canonical account id
/// (the lower-case bare JID); `server` overrides SRV discovery with an explicit
/// `host:port`; `password` is the XMPP password. Never log it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountConfig {
    pub account: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl std::fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountConfig")
            .field("account", &self.account)
            .field("server", &self.server)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

fn parse_bare_jid(raw: &str, trimmed: &str) -> Result<String, String> {
    let bare: jid::BareJid = trimmed
        .parse()
        .map_err(|e| format!("not a valid Jabber ID: {raw:?} ({e})"))?;
    Ok(bare.to_string().to_lowercase())
}

/// Trims, parses and lower-cases a bare account JID. Resources (`/phone`) and
/// domain-only JIDs are refused: Corvus accounts need a local part.
pub fn normalize_jid(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("the Jabber ID is empty".into());
    }
    if trimmed.contains('/') {
        return Err(format!("give a bare Jabber ID without a resource: {raw:?}"));
    }
    if !trimmed.contains('@') {
        return Err(format!(
            "the Jabber ID needs a local part, for example alice@example.org: {raw:?}"
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("not a valid Jabber ID: {raw:?}"));
    }
    parse_bare_jid(raw, trimmed)
}

/// Trims, parses and lower-cases a contact or sender JID. XMPP allows
/// domain-only JIDs for server components such as `pubsub.example.org`.
pub fn normalize_contact_jid(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("the Jabber ID is empty".into());
    }
    if trimmed.contains('/') {
        return Err(format!("give a bare Jabber ID without a resource: {raw:?}"));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("not a valid Jabber ID: {raw:?}"));
    }
    parse_bare_jid(raw, trimmed)
}

/// Trims and checks an explicit server `host:port` override.
pub fn validate_server(server: &str) -> Result<Option<String>, String> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '#' | '?'))
    {
        return Err(format!("not a valid server address: {server:?}"));
    }
    let Some((host, port)) = trimmed.rsplit_once(':') else {
        return Err(format!(
            "the server address needs host:port, for example example.org:5222: {server:?}"
        ));
    };
    if host.is_empty() || port.is_empty() {
        return Err(format!("not a valid server address: {server:?}"));
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| format!("not a valid port: {port:?}"))?;
    if parsed == 0 {
        return Err("not a valid port: 0".into());
    }
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return Err(format!(
            "put IPv6 server addresses in brackets, for example [::1]:5222: {server:?}"
        ));
    }
    Ok(Some(format!("{host}:{parsed}")))
}

/// Stores the account id and the configuration of one account. When an unlock
/// secret is available, the configuration (which holds the password) is
/// encrypted with it.
pub fn save_config(config: &AccountConfig) -> Result<(), String> {
    let root = root()?;
    let crypto = secrets::crypto()?;
    save_config_at(&root, config, crypto)
}

fn save_config_at(
    root: &Path,
    config: &AccountConfig,
    crypto: Option<&Crypto>,
) -> Result<(), String> {
    create_account_dir_in(root, &config.account)?;
    let dir = account_dir_in(root, &config.account);
    let config_path = dir.join("config.json");
    if crypto.is_none() {
        if let Ok(stored) = fs::read(&config_path) {
            if secrets::is_frame(&stored) {
                return Err(format!(
                    "the account {:?} is encrypted; set {} or start it from Corvus",
                    config.account,
                    secrets::SECRET_ENV
                ));
            }
        }
    }
    let json =
        serde_json::to_vec_pretty(config).map_err(|e| format!("cannot encode the account: {e}"))?;
    write_atomic(&dir.join("account"), config.account.as_bytes())
        .map_err(|e| format!("cannot store the account id: {e}"))?;
    secrets::write_file(
        &config_path,
        Purpose::Config,
        &directory_name(&config.account),
        &json,
        crypto,
    )
    .map_err(|e| format!("cannot store the account configuration: {e}"))
}

/// Loads the configuration of one account. Encrypted configs require the
/// matching secret; plaintext configs are encrypted on load when a secret is
/// available.
pub fn load_config(account: &str) -> Result<AccountConfig, String> {
    let root = root()?;
    let crypto = secrets::crypto()?;
    load_config_at(&root, account, crypto)
}

fn load_config_at(
    root: &Path,
    account: &str,
    crypto: Option<&Crypto>,
) -> Result<AccountConfig, String> {
    let path = account_dir_in(root, account).join("config.json");
    let bytes = secrets::read_file(&path, Purpose::Config, &directory_name(account), crypto)
        .map_err(|e| format!("cannot read the account {account:?}: {e}"))?
        .ok_or_else(|| format!("cannot read the account {account:?}: no such file"))?;
    let config: AccountConfig = serde_json::from_slice(&bytes)
        .map_err(|e| format!("the account {account:?} is damaged: {e}"))?;
    if config.account != account || config.account.is_empty() {
        return Err(format!("the account {account:?} is damaged"));
    }
    Ok(config)
}

/// The account id stored in one directory, if it is a corvus-xmpp account.
pub fn account_of(dir: &Path) -> Option<String> {
    let text = fs::read_to_string(dir.join("account")).ok()?;
    let text = text.trim().to_owned();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Every account with a directory, sorted for stable output.
pub fn list() -> Vec<String> {
    let Ok(root) = root() else {
        return Vec::new();
    };
    let base = root.join("accounts");
    let Ok(entries) = fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut accounts: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| account_of(&entry.path()))
        .collect();
    accounts.sort();
    accounts
}

/// Removes the local account, including the OMEMO store. It does not log the
/// client out on the server.
pub fn remove(account: &str) -> Result<(), String> {
    let dir = account_dir(account)?;
    if !dir.exists() {
        return Err(format!("no such account: {account}"));
    }
    fs::remove_dir_all(&dir).map_err(|e| format!("cannot remove the account {account:?}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_name_hides_the_account_and_is_stable() {
        let a = directory_name("alice@example.org");
        let b = directory_name("alice@example.org");
        let c = directory_name("bob@example.org");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 16);
        assert!(!a.contains("alice") && !a.contains("example"));
    }

    #[test]
    fn jids_are_normalized_to_bare_lower_case() {
        assert_eq!(
            normalize_jid(" Alice@Example.ORG ").expect("a JID"),
            "alice@example.org"
        );
        assert!(normalize_jid("").is_err());
        assert!(normalize_jid("alice").is_err());
        assert!(normalize_jid("alice@example.org/phone").is_err());
        assert!(normalize_jid("a b@example.org").is_err());
    }

    #[test]
    fn contact_jids_may_be_domain_only() {
        assert_eq!(
            normalize_contact_jid(" PubSub.Example.ORG ").expect("a contact JID"),
            "pubsub.example.org"
        );
        assert_eq!(
            normalize_contact_jid(" Alice@Example.org ").expect("a contact JID"),
            "alice@example.org"
        );
        assert!(normalize_contact_jid("").is_err());
        assert!(normalize_contact_jid("pubsub.example.org/phone").is_err());
        assert!(normalize_contact_jid("a b@example.org").is_err());
        assert!(normalize_contact_jid("@example.org").is_err());
        assert!(normalize_jid("pubsub.example.org").is_err());
    }

    fn vault_root(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("corvus-xmpp-vault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a temporary root");
        dir
    }

    fn test_config(account: &str) -> AccountConfig {
        AccountConfig {
            account: account.into(),
            server: Some("xmpp.example.org:5222".into()),
            password: Some("xmpp-secret-password".into()),
        }
    }

    #[test]
    fn debug_output_hides_the_password() {
        let debug = format!("{:?}", test_config("alice@example.org"));
        assert!(debug.contains("alice@example.org"));
        assert!(!debug.contains("xmpp-secret-password"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn encrypted_config_round_trips_and_hides_the_password() {
        let root = vault_root("encrypted");
        let account = "alice@example.org";
        let config = test_config(account);
        let crypto = secrets::unlock(&root, "corvus-test-secret", None).expect("a keyring");
        save_config_at(&root, &config, Some(&crypto)).expect("save");
        let path = account_dir_in(&root, account).join("config.json");
        let stored = fs::read(&path).expect("read");
        assert!(secrets::is_frame(&stored));
        assert!(!String::from_utf8_lossy(&stored).contains("xmpp-secret-password"));
        assert_eq!(
            load_config_at(&root, account, Some(&crypto)).expect("load"),
            config
        );
        // An encrypted config must not be overwritten without the secret.
        assert!(save_config_at(&root, &config, None).is_err());
        let stored_again = fs::read(&path).expect("read");
        assert_eq!(stored, stored_again);
        // Another keyring must not open the frame.
        let other = vault_root("other");
        let other_crypto = secrets::unlock(&other, "other-secret", None).expect("another keyring");
        assert!(load_config_at(&root, account, Some(&other_crypto)).is_err());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn plaintext_config_is_encrypted_when_a_secret_becomes_available() {
        let root = vault_root("migrate");
        let account = "bob@example.org";
        let config = test_config(account);
        save_config_at(&root, &config, None).expect("save plain");
        let path = account_dir_in(&root, account).join("config.json");
        let stored = fs::read_to_string(&path).expect("read");
        assert!(stored.contains("xmpp-secret-password"));
        let crypto = secrets::unlock(&root, "corvus-test-secret", None).expect("a keyring");
        assert_eq!(
            load_config_at(&root, account, Some(&crypto)).expect("load"),
            config
        );
        let stored = fs::read(&path).expect("read after migration");
        assert!(secrets::is_frame(&stored));
        assert!(!String::from_utf8_lossy(&stored).contains("xmpp-secret-password"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn server_overrides_need_host_and_port() {
        assert_eq!(validate_server("").expect("no override"), None);
        assert_eq!(
            validate_server(" example.org:5222 ").expect("a server"),
            Some("example.org:5222".into())
        );
        assert_eq!(
            validate_server("[::1]:5222").expect("IPv6"),
            Some("[::1]:5222".into())
        );
        assert!(validate_server("example.org").is_err());
        assert!(validate_server("example.org:0").is_err());
        assert!(validate_server("example.org:notaport").is_err());
        assert!(validate_server("https://example.org:5222").is_err());
        assert!(validate_server("::1:5222").is_err());
    }
}
