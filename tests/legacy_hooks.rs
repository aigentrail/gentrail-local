//! Settings written by the earlier `gentrail-cli`, whose binary this one
//! replaces at the same path.
#![cfg(unix)]
mod support;
use serde_json::{Value, json};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn gentrail() -> &'static str {
    support::gentrail_bin()
}

/// The command line `gentrail-cli` saved, with its own apostrophe quoting.
fn legacy_command(executable: &Path, config: &Path) -> String {
    let quote = |path: &Path| format!("'{}'", path.display().to_string().replace('\'', "'\"'\"'"));
    format!(
        "{} guard hook --config {}",
        quote(executable),
        quote(config)
    )
}

fn legacy_settings(command: &str) -> Value {
    let quiet = json!([{"hooks":[{"type":"command","command":command,"timeout":10,"async":true}]}]);
    json!({
        "permissions": {"allow": ["Read"]},
        "hooks": {
            "PreToolUse": [
                {"matcher":"Read","hooks":[{"type":"command","command":"third-party guard hook --config 'x'"}]},
                {"hooks":[{"type":"command","command":command,"timeout":330,"onFailure":"block"}]},
            ],
            "PostToolUse": quiet,
            "PostToolUseFailure": quiet,
            "Stop": quiet,
        }
    })
}

fn send(home: &Path, command: &str, input: &str) -> Result<Output, Box<dyn Error>> {
    let mut child = Command::new("sh")
        .args(["-c", command])
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(input.as_bytes())?;
    Ok(child.wait_with_output()?)
}

fn event(name: &str, session: &str) -> String {
    json!({"hook_event_name":name,"session_id":session,"tool_name":"Bash","tool_input":{"command":"ls"}})
        .to_string()
}

fn hooks(home: &Path, action: &str, agent: &str) -> Result<Value, Box<dyn Error>> {
    let output = Command::new(gentrail())
        .args(["hooks", action, "--agent", agent, "--home"])
        .arg(home)
        .env("HOME", home)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn replaced_binary_does_not_block_tool_calls_from_earlier_hooks() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
    let home = temp.path().join("home with ' quote");
    fs::create_dir_all(&home)?;
    let config = home.join("connection.json");
    let command = legacy_command(Path::new(gentrail()), &config);
    let connection = |policy: &str| {
        json!({"client":"codex","endpoint":"https://dev.gentrail.ai/api/v1/decide","api_key":"synthetic-key","when_unreachable":policy,"outage_policy_version":2})
            .to_string()
    };
    fs::write(&config, connection("allow"))?;

    // The person is told once per session. Every call goes ahead.
    for (session, told) in [("one", true), ("one", false), ("two", true)] {
        let output = send(&home, &command, &event("PreToolUse", session))?;
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        assert_eq!(!output.stdout.is_empty(), told, "{session}");
        if told {
            let answer: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(
                answer.as_object().map(|fields| fields.len()),
                Some(1),
                "{answer}"
            );
            let text = answer["systemMessage"].as_str().ok_or("message")?;
            assert!(
                text.ends_with("gentrail setup --agent codex --url https://dev.gentrail.ai"),
                "{text}"
            );
            assert!(!text.contains("synthetic-key"));
        }
    }

    // A saved choice to block unchecked calls survives the upgrade.
    fs::write(&config, connection("block"))?;
    let blocked = send(&home, &command, &event("PreToolUse", "three"))?;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(blocked.stdout.is_empty());
    let reason = String::from_utf8(blocked.stderr)?;
    assert!(reason.contains("gentrail setup --agent codex"), "{reason}");
    assert!(!reason.contains("synthetic-key"));

    // Finished work and unreadable input can never be refused.
    for input in [
        event("PostToolUse", "three"),
        event("PostToolUseFailure", "three"),
        event("Stop", "three"),
        "not json".into(),
        String::new(),
    ] {
        let output = send(&home, &command, &input)?;
        assert_eq!(output.status.code(), Some(0), "{input}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }
    fs::remove_file(&config)?;
    let missing = send(&home, &command, &event("PreToolUse", "four"))?;
    assert_eq!(missing.status.code(), Some(0));
    Ok(())
}

#[test]
fn installing_or_removing_hooks_clears_earlier_hooks_for_this_binary() -> Result<(), Box<dyn Error>>
{
    let config = Path::new("/home/me/.gentrail/hooks/0123456789abcdef0123456789abcdef.json");
    for (agent, file) in [
        ("claude", ".claude/settings.json"),
        ("codex", ".codex/hooks.json"),
    ] {
        let temp = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
        let home = temp.path();
        let settings = home.join(file);
        fs::create_dir_all(settings.parent().ok_or("parent")?)?;

        // Reached through a link, as a second command name would be.
        let link = home.join("it's gentrail");
        std::os::unix::fs::symlink(gentrail(), &link)?;
        let before = legacy_settings(&legacy_command(&link, config));
        let third_party = before["hooks"]["PreToolUse"][0].clone();
        fs::write(&settings, before.to_string())?;

        let read = || -> Result<Value, Box<dyn Error>> {
            Ok(serde_json::from_slice(&fs::read(&settings)?)?)
        };
        hooks(home, "status", agent)?;
        assert_eq!(read()?, before, "status is read-only");

        hooks(home, "install", agent)?;
        let installed = read()?;
        assert!(!installed.to_string().contains("0123456789abcdef"));
        assert_eq!(installed["permissions"], before["permissions"]);
        assert_eq!(installed["hooks"]["PreToolUse"][0], third_party);
        assert_eq!(
            installed["hooks"]["PreToolUse"].as_array().map(Vec::len),
            Some(2)
        );
        assert!(installed["hooks"].get("Stop").is_none());
        assert_eq!(hooks(home, "status", agent)?[0]["state"], "configured");

        // Removing works too, before any new hook was installed.
        fs::write(&settings, before.to_string())?;
        hooks(home, "uninstall", agent)?;
        assert_eq!(
            read()?,
            json!({"permissions":before["permissions"],"hooks":{"PreToolUse":[third_party]}})
        );

        // Another installed binary still understands its own hooks.
        let other = home.join("other-gentrail");
        fs::write(&other, "#!/bin/sh\n")?;
        let kept = legacy_settings(&legacy_command(&other, config));
        fs::write(&settings, kept.to_string())?;
        hooks(home, "install", agent)?;
        hooks(home, "uninstall", agent)?;
        assert_eq!(read()?, kept);
    }
    Ok(())
}
