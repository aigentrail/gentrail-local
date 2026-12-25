mod support;
use std::process::{Command, Stdio};

#[test]
fn non_tty_defaults_to_help_and_explicit_tui_fails_without_scanning()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let missing_home = home.path().join("not-created");
    let invoke = |arguments: &[&str]| {
        Command::new(support::gentrail_bin())
            .args(arguments)
            .stdin(Stdio::null())
            .env("HOME", &missing_home)
            .current_dir(home.path())
            .output()
    };
    let help = invoke(&["--help"])?;
    assert!(help.status.success());
    for arguments in [&[][..], &["tui", "--help"][..], &["tui", "-h"][..]] {
        let output = invoke(arguments)?;
        assert!(output.status.success());
        assert_eq!(output.stdout, help.stdout);
        assert!(output.stderr.is_empty());
    }
    for arguments in [
        &["tui"][..],
        &["tui", "--theme", "auto"][..],
        &["tui", "--theme=dark"][..],
        &["tui", "--theme", "light"][..],
        &["tui", "--scope", "dir", "--mode", "enforce"][..],
    ] {
        let output = invoke(arguments)?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr)?,
            "gentrail: tui requires interactive stdin and stdout. Use scan --json or status for JSON\n"
        );
    }
    for arguments in [
        &["tui", "--scope", "repo"][..],
        &["tui", "--scope", "unknown"][..],
        &["tui", "--mode", "unknown"][..],
        &["tui", "--theme", "private-canary"][..],
        &["tui", "--theme", "dark", "--theme", "light"][..],
        &["tui", "--theme"][..],
        &["status", "--theme", "dark"][..],
        &["tui", "--scope", "user", "--scope", "dir"][..],
        &["tui", "--condition", "private-canary"][..],
        &["tui", "--as-of", "private-canary"][..],
        &["tui", "--home", "relative"][..],
    ] {
        let output = invoke(arguments)?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8(output.stderr)?.contains("private-canary"));
    }
    assert!(!missing_home.exists());
    Ok(())
}
