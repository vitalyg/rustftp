use crate::url::{FtpUrl, Scheme};
#[cfg(target_os = "macos")]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct StoredCredential {
    pub account: String,
    pub password: String,
}

#[cfg(target_os = "macos")]
fn proto_fourcc(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::Ftp => "ftp ",
        Scheme::Sftp => "ssh ",
    }
}

#[cfg(target_os = "macos")]
fn hex_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(target_os = "macos")]
fn escape_security_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Store (or update) a credential in the macOS default Keychain as an Internet Password item.
/// Uses `/usr/bin/security -i` over stdin + hex-encoded password (`-X`) so the password NEVER
/// appears in process argv (`ps`) and safely handles arbitrary special characters.
#[cfg(target_os = "macos")]
pub fn store_password(url: &FtpUrl, account: &str, password: &str) -> Result<(), String> {
    if account.is_empty() {
        return Err("cannot store Keychain entry with empty username (use ftp://user@host or sftp://user@host)".to_string());
    }
    let proto = proto_fourcc(url.scheme);
    let label = format!("rustftp ({})", url.host);
    let hex_pw = hex_encode(password);

    let line = format!(
        "add-internet-password -a {} -s {} -P {} -r {} -l {} -U -X {}\n",
        escape_security_arg(account),
        escape_security_arg(&url.host),
        url.port,
        escape_security_arg(proto),
        escape_security_arg(&label),
        hex_pw
    );

    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch /usr/bin/security: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("failed to write to security stdin: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("security command failed: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("macOS Keychain store failed: {}", stderr.trim()));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn store_password(_url: &FtpUrl, _account: &str, _password: &str) -> Result<(), String> {
    Err("macOS Keychain is only supported on macOS".to_string())
}

/// Look up a stored credential in macOS Keychain for `(scheme, host, port, optional account)`.
/// Returns `Ok(None)` cleanly if no matching item exists.
#[cfg(target_os = "macos")]
pub fn find_credential(url: &FtpUrl) -> Result<Option<StoredCredential>, String> {
    let proto = proto_fourcc(url.scheme);
    let port_s = url.port.to_string();

    // First discover account name if not explicitly provided in URL
    let account = if url.has_explicit_user && !url.user.is_empty() {
        url.user.clone()
    } else {
        let meta = Command::new("/usr/bin/security")
            .args([
                "find-internet-password",
                "-s",
                &url.host,
                "-P",
                &port_s,
                "-r",
                proto,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("failed to query macOS Keychain: {e}"))?;
        if !meta.status.success() {
            return Ok(None);
        }
        let stdout = String::from_utf8_lossy(&meta.stdout);
        match parse_keychain_acct(&stdout) {
            Some(acct) => acct,
            None => return Ok(None),
        }
    };

    let mut args = vec![
        "find-internet-password",
        "-s",
        &url.host,
        "-P",
        &port_s,
        "-r",
        proto,
        "-a",
        &account,
        "-w",
    ];
    // Keep args clean
    let _ = &mut args;

    let out = Command::new("/usr/bin/security")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to read password from macOS Keychain: {e}"))?;

    if !out.status.success() {
        return Ok(None);
    }

    let raw = String::from_utf8_lossy(&out.stdout);
    let password = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
    Ok(Some(StoredCredential { account, password }))
}

#[cfg(not(target_os = "macos"))]
pub fn find_credential(_url: &FtpUrl) -> Result<Option<StoredCredential>, String> {
    Ok(None)
}

/// Delete a stored credential from macOS Keychain.
#[cfg(target_os = "macos")]
pub fn delete_password(url: &FtpUrl) -> Result<(), String> {
    let proto = proto_fourcc(url.scheme);
    let port_s = url.port.to_string();
    let mut cmd = Command::new("/usr/bin/security");
    cmd.args([
        "delete-internet-password",
        "-s",
        &url.host,
        "-P",
        &port_s,
        "-r",
        proto,
    ]);
    if url.has_explicit_user && !url.user.is_empty() {
        cmd.args(["-a", &url.user]);
    }
    let out = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run /usr/bin/security: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("macOS Keychain delete failed: {}", stderr.trim()));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn delete_password(_url: &FtpUrl) -> Result<(), String> {
    Err("macOS Keychain is only supported on macOS".to_string())
}

/// Populate `url.user` / `url.pass` from macOS Keychain if password wasn't explicitly provided.
/// Only queries Keychain when `url.has_explicit_user` OR `force_lookup` is true (so anonymous
/// public FTP mirrors like `ftp://ftp.gnu.org/...` incur zero Keychain overhead!).
pub fn resolve_url_credentials(url: &mut FtpUrl, enabled: bool, force_lookup: bool) -> bool {
    if !enabled || url.has_explicit_pass {
        return false;
    }
    if !url.has_explicit_user && !force_lookup {
        return false;
    }
    if let Ok(Some(cred)) = find_credential(url) {
        if !url.has_explicit_user || url.user.is_empty() {
            url.user = cred.account;
            url.has_explicit_user = true;
        }
        url.pass = cred.password;
        url.has_explicit_pass = true;
        return true;
    }
    false
}

/// Securely prompt for a password on `/dev/tty` with echo disabled via `stty -echo`,
/// or read from stdin when `from_stdin` is true.
pub fn read_password_prompt(prompt: &str, from_stdin: bool) -> Result<String, String> {
    use std::io::BufRead;
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read password from stdin: {e}"))?;
        return Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string());
    }

    eprint!("{prompt}");
    let _ = std::io::stderr().flush();

    #[cfg(unix)]
    {
        // Disable terminal echo cleanly while reading from /dev/tty
        let _ = std::process::Command::new("/bin/stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .status();
        let mut line = String::new();
        let res = std::io::stdin().lock().read_line(&mut line);
        let _ = std::process::Command::new("/bin/stty")
            .arg("echo")
            .stdin(Stdio::inherit())
            .status();
        eprintln!();
        res.map_err(|e| format!("failed to read password: {e}"))?;
        Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
    }
    #[cfg(not(unix))]
    {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read password: {e}"))?;
        Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
    }
}

#[cfg(target_os = "macos")]
fn parse_keychain_acct(output: &str) -> Option<String> {
    // Line format: `    "acct"<blob>="demo"`
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("\"acct\"<blob>=") {
            let unquoted = rest.trim().trim_matches('"');
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    use super::*;

    #[test]
    #[cfg(target_os = "macos")]
    fn parse_keychain_acct_line() {
        let sample = r#"keychain: "/Users/test/Library/Keychains/login.keychain-db"
attributes:
    "acct"<blob>="alice@example.com"
    "ptcl"<uint32>="ssh "
"#;
        assert_eq!(
            parse_keychain_acct(sample).as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(hex_encode("p@ss'1"), "704073732731");
    }
}
