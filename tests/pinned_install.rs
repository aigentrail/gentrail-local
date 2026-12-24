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
    let base_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let run = |args: &[&str]| -> std::io::Result<std::process::Output> {
        Command::new("sh")
            .env_clear()
            .env("PATH", format!("{}:{base_path}", root.display()))
            .env("HOME", root)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh"))
            .args(args)
            .output()
    };
    let args = ["--version", "v1.2.3", "--checksums-sha256", &pinned];
    assert!(!run(&["--checksums-sha256", &pinned])?.status.success());
    assert!(
        !run(&["--version", "v1.2.3", "--checksums-sha256", ""])?
            .status
            .success()
    );
    assert!(
        !run(&["--version", "v1.2.3", "--checksums-sha256", &"0".repeat(64)])?
            .status
            .success()
    );
    fs::write(&archive, b"changed archive")?;
    assert!(!run(&args)?.status.success());
    assert!(!root.join("ran").exists());

    // Pre-existing legacy binary without gentrail-local symlink is preserved on
    // bad checksum, then atomically replaced once verification succeeds.
    let bin_dir = root.join(".local/bin");
    fs::create_dir_all(&bin_dir)?;
    fs::write(bin_dir.join("gentrail"), b"legacy-binary")?;
    assert!(!run(&args)?.status.success());
    assert_eq!(fs::read(bin_dir.join("gentrail"))?, b"legacy-binary");

    fs::write(&archive, &bytes)?;
    let installed = run(&args)?;
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let printed = String::from_utf8_lossy(&installed.stdout);
    assert!(printed.contains("export PATH="));
    // Replacing the binary leaves hooks alone, so an upgrade says how to check them.
    assert!(printed.contains("/gentrail\" doctor"), "{printed}");
    assert!(root.join("ran").exists());
    assert!(bin_dir.join("gentrail-local").is_symlink());

    // Replacing a symlink at ~/.local/bin/gentrail must never overwrite its target.
    let outside = root.join("outside-target");
    fs::write(&outside, b"do-not-modify")?;
    fs::remove_file(bin_dir.join("gentrail"))?;
    std::os::unix::fs::symlink(&outside, bin_dir.join("gentrail"))?;
    assert!(run(&args)?.status.success());
    assert_eq!(fs::read(&outside)?, b"do-not-modify");
    assert!(!bin_dir.join("gentrail").is_symlink());
    Ok(())
}
