//! OS keychain credential storage (macOS Keychain via `security`, Linux
//! Secret Service via `secret-tool`) with transparent fallback to `0600`
//! connection files in headless/CI environments. Windows uses the
//! connection files, which inherit the profile's owner-only ACL.

#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::{Command, Stdio};

pub const SERVICE_NAME: &str = "gentrail-local";
pub const KEYCHAIN_SENTINEL: &str = "__gentrail_keychain__";

fn keychain_disabled() -> bool {
    std::env::var("GENTRAIL_CREDSTORE")
        .map(|v| v.eq_ignore_ascii_case("file") || v.eq_ignore_ascii_case("off"))
        .unwrap_or(false)
}

/// Store `secret` in the OS keychain for `account`. Returns `true` if stored
/// in the keychain, or `false` if unavailable (caller should fall back to
/// `0600` file storage).
pub fn store(account: &str, secret: &str) -> bool {
    if keychain_disabled() {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                SERVICE_NAME,
                "-a",
                account,
                "-w",
                secret,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(mut child) = Command::new("secret-tool")
            .args([
                "store",
                "--label=Gentrail SaaS API Key",
                "service",
                SERVICE_NAME,
                "account",
                account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(secret.as_bytes());
        }
        child.wait().is_ok_and(|s| s.success())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (account, secret);
        false
    }
}

/// Retrieve a secret from the OS keychain for `account`.
pub fn load(account: &str) -> Option<String> {
    if keychain_disabled() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                SERVICE_NAME,
                "-a",
                account,
                "-w",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let secret = String::from_utf8(out.stdout).ok()?.trim().to_owned();
        (!secret.is_empty()).then_some(secret)
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("secret-tool")
            .args(["lookup", "service", SERVICE_NAME, "account", account])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let secret = String::from_utf8(out.stdout).ok()?.trim().to_owned();
        (!secret.is_empty()).then_some(secret)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = account;
        None
    }
}

/// Best-effort removal of `account` from the OS keychain.
pub fn delete(account: &str) {
    if keychain_disabled() {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", SERVICE_NAME, "-a", account])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("secret-tool")
            .args(["clear", "service", SERVICE_NAME, "account", account])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = account;
    }
}
