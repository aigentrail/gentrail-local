#![cfg(unix)]
mod support;
use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn cli(home: &Path) -> Command {
    let mut cmd = Command::new(support::gentrail_bin());
    cmd.env_clear().env("HOME", home);
    cmd
}

fn findings(home: &Path) -> Result<Value, Box<dyn std::error::Error>> {
    let mut child = cli(home)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latest_findings"}}
"#,
    )?;
    let response = child.wait_with_output()?;
    assert!(response.status.success());
    let message: Value = serde_json::from_slice(&response.stdout)?;
    Ok(serde_json::from_str(
        message["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing findings")?,
    )?)
}

#[test]
fn private_restore_round_trips_reports_and_rejects_clobber_and_corruption()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let source = root.join("source");
    let dest = root.join("dest");
    let archive = root.join("backup.gt");
    let logs = source.join(".claude/projects/demo");
    let rules = ".config/gentrail/rules.json";
    fs::create_dir_all(&logs)?;
    fs::create_dir_all(source.join(".config/gentrail"))?;
    fs::create_dir(&dest)?;
    for i in 0..4 {
        fs::write(
            logs.join(format!("{i}.jsonl")),
            include_bytes!("fixtures/claude.jsonl"),
        )?;
    }
    fs::write(
        source.join(rules),
        r#"{"rules":[{"action":"WARN","condition":{"cel":"true"}}]}"#,
    )?;
    assert!(
        cli(&source)
            .args([
                "scan",
                "--recommendations",
                "--json",
                "--as-of",
                "2026-02-01T00:00:00Z"
            ])
            .output()?
            .status
            .success()
    );
    let expected = findings(&source)?;
    assert_eq!(expected["report"]["claude"]["tasks"], 4);
    assert!(
        !expected["recommendations"]
            .as_array()
            .ok_or("recommendations")?
            .is_empty()
    );
    assert!(
        expected["recommendations"]
            .as_array()
            .ok_or("recommendations")?
            .iter()
            .all(|item| item.get("evidence").is_none())
    );
    let save = || cli(&source).arg("backup").arg(&archive).output();
    assert!(save()?.status.success());
    assert_eq!(fs::metadata(&archive)?.permissions().mode() & 0o077, 0);
    assert!(!fs::read_to_string(&archive)?.contains("private-canary"));
    assert!(!save()?.status.success());
    let restore = |args: &[&str]| cli(&dest).arg("restore").arg(&archive).args(args).output();
    assert!(restore(&[])?.status.success());
    assert_eq!(findings(&dest)?, expected);
    assert_eq!(fs::read(dest.join(rules))?, fs::read(source.join(rules))?);
    fs::write(dest.join(rules), r#"{"rules":[]}"#)?;
    assert!(!restore(&[])?.status.success());
    let original = fs::read(&archive)?;
    let database = dest.join(".gentrail/history.db");
    let before = fs::read(&database)?;
    fs::write(&archive, &original[..original.len() - 1])?;
    assert!(!restore(&["--replace"])?.status.success());
    assert_eq!(fs::read(&database)?, before);
    assert_eq!(fs::read_to_string(dest.join(rules))?, r#"{"rules":[]}"#);
    fs::write(&archive, original)?;
    assert!(restore(&["--replace"])?.status.success());
    assert_eq!(fs::read(dest.join(rules))?, fs::read(source.join(rules))?);
    Ok(())
}
