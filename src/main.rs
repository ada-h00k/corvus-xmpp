//! corvus-xmpp: the XMPP backend for Corvus with OMEMO 2 encryption.
//!
//! Corvus drives its backends as separate programs over a line protocol, the
//! same way it drives `corvus-cli` for Signal and `corvus-matrix` for Matrix.
//! This program speaks that protocol for XMPP: one account is one bare Jabber
//! ID. Outgoing messages are encrypted with OMEMO 2; a plaintext send needs an
//! explicit `allowPlaintext: true` from the caller, which Corvus only passes
//! after the user confirmed it.
//!
//! ```
//! corvus-xmpp --version
//! corvus-xmpp describe
//! corvus-xmpp login --jid alice@example.org [--server host:port]
//! corvus-xmpp -o json listAccounts
//! corvus-xmpp -a alice@example.org jsonRpc
//! ```

mod accounts;
mod attachments;
mod envelope;
mod protocol;
mod secrets;
mod xmpp;

use serde_json::json;

const NAME: &str = "corvus-xmpp";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The backend protocol this program implements. 1 is the version `corvus-cli`
/// speaks today.
const PROTOCOL_VERSION: u32 = 1;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(message) = run(&args) {
        eprintln!("{NAME}: {message}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    // Read Corvus's unlock secret first and remove it from the environment, so
    // no child process or environment listing can see it.
    secrets::init();
    let first = args.first().map(String::as_str).unwrap_or("");
    match first {
        "" | "--help" | "-h" => {
            help();
            Ok(())
        }
        "--version" | "-v" => {
            println!("{NAME} {VERSION}");
            Ok(())
        }
        "describe" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&describe()).expect("a JSON value")
            );
            Ok(())
        }
        "login" => login(&args[1..]),
        "logout" => logout(&args[1..]),
        _ => {
            if args.iter().any(|arg| arg == "listAccounts") {
                return list_accounts();
            }
            if args.iter().any(|arg| arg == "jsonRpc") {
                let account = args
                    .iter()
                    .position(|arg| arg == "-a")
                    .and_then(|index| args.get(index + 1))
                    .cloned()
                    .ok_or("jsonRpc needs an account (-a <account>)")?;
                return daemon(&account);
            }
            Err(format!(
                "unknown command \"{}\"; try --help",
                args.join(" ")
            ))
        }
    }
}

fn help() {
    println!(
        "{NAME} {VERSION} — the XMPP backend for Corvus\n\
         \n\
         usage:\n  \
         {NAME} --version\n  \
         {NAME} describe\n  \
         {NAME} login --jid <bare jid> [--server <host:port>]\n  \
         {NAME} logout -a <account>\n  \
         {NAME} -o json listAccounts\n  \
         {NAME} -a <account> jsonRpc\n\
         \n\
         One account is one bare Jabber ID (alice@example.org). The password is\n\
         read from CORVUS_XMPP_PASSWORD; Corvus passes it that way so it never shows\n\
         up in the process list. --server skips SRV discovery and connects to the\n\
         given host:port (StartTLS is always required).\n\
         \n\
         The account directory lives in $XDG_DATA_HOME/corvus-xmpp (falling back to\n\
         $HOME/.local/share/corvus-xmpp). CORVUS_XMPP_DATA_DIR overrides the location.\n\
         Corvus also passes its keychain/passphrase secret in CORVUS_CLI_SECRET;\n\
         the saved account configuration (including the password) is then encrypted\n\
         at rest with the same keyring scheme as corvus-cli.\n\
         \n\
         Messages are encrypted with OMEMO 2. A message is sent unencrypted only\n\
         after the caller confirmed it with allowPlaintext: true."
    );
}

/// The handshake Corvus uses to know what this backend can do.
fn describe() -> serde_json::Value {
    json!({
        "protocol": "corvus-backend",
        "version": PROTOCOL_VERSION,
        "id": "xmpp",
        "name": "XMPP",
        "program": NAME,
        "programVersion": VERSION,
        "accounts": accounts::list(),
        // Only what is really implemented. Reactions, edits, deletes,
        // polls, receipts and read markers are absent rather than
        // half-working.
        "capabilities": [
            "text",
            "attachments",
            "groups",
            "rooms",
            "profiles",
            "contact_profiles",
            "omemo"
        ]
    })
}

fn list_accounts() -> Result<(), String> {
    let accounts: Vec<serde_json::Value> = accounts::list()
        .iter()
        .map(|account| json!({"number": account}))
        .collect();
    println!("{}", json!(accounts));
    Ok(())
}

fn daemon(account: &str) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?;
    runtime.block_on(xmpp::serve(account))
}

/// Picks the value of a `--name value` or `--name=value` option.
fn take_value(args: &[String], index: &mut usize, name: &str) -> Result<String, String> {
    let arg = &args[*index];
    if let Some((_, value)) = arg.split_once('=') {
        return Ok(value.to_owned());
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{name} needs a value"))
}

fn option_name(arg: &str) -> &str {
    arg.split_once('=').map(|(name, _)| name).unwrap_or(arg)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn login(args: &[String]) -> Result<(), String> {
    let mut jid_raw: Option<String> = None;
    let mut server_raw: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        match option_name(arg) {
            "--jid" | "--account" => jid_raw = Some(take_value(args, &mut index, "--jid")?),
            "--server" => server_raw = Some(take_value(args, &mut index, "--server")?),
            other => return Err(format!("unknown option {other:?}")),
        }
        index += 1;
    }
    let jid_raw = jid_raw.ok_or("login needs --jid <bare jid>")?;
    let account = accounts::normalize_jid(&jid_raw)?;
    let server = accounts::validate_server(server_raw.as_deref().unwrap_or(""))?;
    let password = non_empty_env("CORVUS_XMPP_PASSWORD")
        .ok_or("set CORVUS_XMPP_PASSWORD before logging in")?;

    let existed = accounts::account_dir(&account)?
        .join("config.json")
        .exists();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?;
    let result = runtime.block_on(xmpp::login_check(&account, &account, &server, &password));
    if let Err(message) = result {
        if !existed {
            let _ = accounts::remove(&account);
        }
        return Err(message);
    }
    let config = accounts::AccountConfig {
        account: account.clone(),
        server,
        password: Some(password),
    };
    if let Err(message) = accounts::save_config(&config) {
        if !existed {
            let _ = accounts::remove(&account);
        }
        return Err(message);
    }
    println!("{account}");
    Ok(())
}

fn logout(args: &[String]) -> Result<(), String> {
    let mut account: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match option_name(&args[index]) {
            "-a" | "--account" => account = Some(take_value(args, &mut index, "-a")?),
            other => return Err(format!("unknown option {other:?}")),
        }
        index += 1;
    }
    let account = account.ok_or("logout needs an account (-a <account>)")?;
    accounts::remove(&account)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_line_names_this_program() {
        assert!(format!("{NAME} {VERSION}").starts_with("corvus-xmpp "));
    }

    #[test]
    fn describe_declares_the_protocol_it_speaks() {
        let described = describe();
        assert_eq!(described["protocol"], json!("corvus-backend"));
        assert_eq!(described["version"], json!(PROTOCOL_VERSION));
        assert_eq!(described["id"], json!("xmpp"));
        assert_eq!(described["name"], json!("XMPP"));
        assert_eq!(described["program"], json!("corvus-xmpp"));
        let capabilities = described["capabilities"].as_array().expect("a list");
        assert!(capabilities.iter().any(|capability| capability == "text"));
        assert!(capabilities.iter().any(|capability| capability == "omemo"));
        assert!(capabilities
            .iter()
            .any(|capability| capability == "attachments"));
        assert!(capabilities
            .iter()
            .any(|capability| capability == "contact_profiles"));
    }

    #[test]
    fn jsonrpc_without_an_account_is_refused() {
        let args: Vec<String> = ["jsonRpc"].iter().map(|s| s.to_string()).collect();
        assert!(run(&args).is_err());
    }

    #[test]
    fn an_unknown_command_is_refused() {
        let args: Vec<String> = ["frobnicate"].iter().map(|s| s.to_string()).collect();
        assert!(run(&args).is_err());
    }

    #[test]
    fn login_refuses_bad_options_before_connecting() {
        let args: Vec<String> = "--jid alice@example.org --server example.org"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert!(login(&args).is_err());
        let args: Vec<String> = "--jid alice@example.org --server example.org:0"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert!(login(&args).is_err());
        let args: Vec<String> = "--jid not-a-jid"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert!(login(&args).is_err());
        let args: Vec<String> = "--jid alice@example.org/nick"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert!(login(&args).is_err());
        let args: Vec<String> = ["login"].iter().map(|s| s.to_string()).collect();
        assert!(login(&args).is_err());
    }
}
