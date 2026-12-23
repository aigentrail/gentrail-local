//! Exercise the installer with synthetic release assets and no network.
#![cfg(unix)]

use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn release_and_manifest_must_match_before_running_the_binary()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    let tool = |name: &str, script: &str| -> std::io::Result<()> {
        let path = root.join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{script}\n"))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
    };
    tool(
        "uname",
        r#"case "$1" in -s) echo Linux;; -m) echo aarch64;; *) exit 2;; esac"#,
    )?;
    tool(
        "curl",
        r#"while [ "$1" != -o ]; do shift; done
case "$3" in
  https://github.com/aigentrail/gentrail-local/releases/download/v1.2.3/gentrail-linux-aarch64.tar.gz) cp "$HOME/archive.tar.gz" "$2";;
  https://github.com/aigentrail/gentrail-local/releases/download/v1.2.3/SHA256SUMS) cp "$HOME/SHA256SUMS" "$2";;
  *) exit 2;;
esac"#,
    )?;
    tool("gentrail", r#"test "$1" = --version && touch "$HOME/ran""#)?;
    assert!(
        Command::new("tar")
            .current_dir(root)
            .args(["-czf", "archive.tar.gz", "gentrail"])
            .status()?
            .success()
    );
    let archive = root.join("archive.tar.gz");
    let bytes = fs::read(&archive)?;
    let manifest = format!(
        "{:x}  gentrail-linux-aarch64.tar.gz\n",
        Sha256::digest(&bytes)
    );
    let pinned = format!("{:x}", Sha256::digest(manifest.as_bytes()));
    fs::write(root.join("SHA256SUMS"), &manifest)?;
    let run = |args: &[&str]| -> std::io::Result<bool> {
        let output = Command::new("sh")
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .env("HOME", root)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh"))
            .args(args)
            .output()?;
        Ok(output.status.success())
    };
    let args = ["--version", "v1.2.3", "--checksums-sha256", &pinned];
    assert!(!run(&["--checksums-sha256", &pinned])?);
    assert!(!run(&["--version", "v1.2.3", "--checksums-sha256", ""])?);
    assert!(!run(&[
        "--version",
        "v1.2.3",
        "--checksums-sha256",
        &"0".repeat(64)
    ])?);
    fs::write(&archive, b"changed archive")?;
    assert!(!run(&args)?);
    assert!(!root.join("ran").exists());
    fs::write(&archive, &bytes)?;
    assert!(run(&args)?);
    assert!(root.join("ran").exists());
    assert!(root.join(".local/bin/gentrail-local").is_symlink());
    Ok(())
}
