//! Exercise the nightly workflow's CI gate with a synthetic `gh` and no network.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::TempDir;

const WORKFLOW: &str = include_str!("../.github/workflows/nightly-release.yml");
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const URL: &str = "https://github.example/actions/runs/1";

#[test]
fn every_nightly_job_waits_for_the_gate() {
    for job in [
        "  build-linux:\n    needs: gate\n",
        "  build-darwin:\n    needs: gate\n",
        "  publish-nightly:\n    needs: [gate, build-linux, build-darwin]\n",
    ] {
        assert!(WORKFLOW.contains(job), "missing gate dependency: {job}");
    }
}

// Regression: two nightlies from different commits both said `gentrail 0.8.12`.
#[test]
fn every_nightly_build_names_its_commit() {
    let env = "      GENTRAIL_BUILD: ${{ needs.gate.outputs.build }}\n";
    assert_eq!(WORKFLOW.matches(env).count(), 2, "Linux and Darwin builds");
}

#[test]
fn only_a_passing_main_ci_run_reaches_the_builds() -> Result<(), Box<dyn std::error::Error>> {
    let (_, step) = WORKFLOW
        .split_once("- name: Require a passing main CI run for this commit\n")
        .ok_or("the workflow has no CI gate step")?;
    let (_, body) = step
        .split_once("run: |\n")
        .ok_or("the gate has no script")?;
    let script: String = body
        .lines()
        .take_while(|line| line.starts_with("          "))
        .map(|line| format!("{}\n", line.trim_start_matches("          ")))
        .collect();

    let tmp = TempDir::new()?;
    let root = tmp.path();
    let gh = root.join("gh");
    // The query must name this commit's push run on main, not any run of ci.
    fs::write(
        &gh,
        "#!/bin/sh\ncase \"$2\" in\n  \"repos/owner/repo/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha=$SHA\"*) ;;\n  *) exit 2 ;;\nesac\ntest -n \"$RUN\" || exit 1\necho \"$RUN\"\n",
    )?;
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755))?;
    let base_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let output = root.join("output");
    let gate = |run: &str| -> Result<(bool, String), Box<dyn std::error::Error>> {
        fs::write(&output, "")?;
        let result = Command::new("bash")
            .args(["-c", &script])
            .env("PATH", format!("{}:{base_path}", root.display()))
            .env("GITHUB_REPOSITORY", "owner/repo")
            .env("GITHUB_OUTPUT", &output)
            .env("SHA", SHA)
            .env("RUN", run)
            .output()?;
        Ok((result.status.success(), fs::read_to_string(&output)?))
    };

    assert_eq!(
        gate(&format!("success {URL}"))?,
        (
            true,
            format!("sha={SHA}\nbuild=nightly 0123456\nurl={URL}\n")
        )
    );
    // The empty value makes `gh` itself fail.
    for state in [
        "failure",
        "cancelled",
        "timed_out",
        "in_progress",
        "queued",
        "missing",
        "",
    ] {
        let run = if state.is_empty() {
            String::new()
        } else {
            format!("{state} {URL}")
        };
        assert_eq!(
            gate(&run)?,
            (false, String::new()),
            "state {state:?} passed the gate"
        );
    }
    Ok(())
}
