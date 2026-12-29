//! Exercise the nightly workflow's CI gate with a synthetic `gh` and no network.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::TempDir;

const WORKFLOW: &str = include_str!("../.github/workflows/nightly-release.yml");
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const OLDER: &str = "89abcdef0123456789abcdef0123456789abcdef";
const URL: &str = "https://github.example/actions/runs/1";

#[test]
fn every_nightly_job_waits_for_the_gate() {
    for job in [
        "  build:\n    needs: gate\n    if: needs.gate.outputs.sha != ''\n",
        "  publish-nightly:\n    needs: [gate, build]\n",
    ] {
        assert!(WORKFLOW.contains(job), "missing gate dependency: {job}");
    }
    for artifact in [
        "gentrail-linux-x86_64",
        "gentrail-linux-aarch64",
        "gentrail-darwin-arm64",
        "gentrail-darwin-x86_64",
        "gentrail-windows-x86_64",
    ] {
        assert!(
            WORKFLOW.contains(artifact),
            "missing nightly target archive: {artifact}"
        );
    }
}

// Regression: two nightlies from different commits both said `gentrail 0.8.12`.
#[test]
fn every_nightly_build_names_its_commit() {
    let env = "      GENTRAIL_BUILD: ${{ needs.gate.outputs.build }}\n";
    assert_eq!(WORKFLOW.matches(env).count(), 1, "unified nightly matrix");
}

// Regression: CI of an older commit finished last, and its nightly replaced the
// newer one.
#[test]
fn a_nightly_is_the_newest_commit_that_passed_ci() -> Result<(), Box<dyn std::error::Error>> {
    let (_, step) = WORKFLOW
        .split_once("- name: Pick the newest commit on main that passed CI\n")
        .ok_or("the workflow has no CI gate step")?;
    // The list can lack the run that started this one. Without it the gate saw
    // the published commit as the newest and skipped the nightly.
    assert!(step.contains("STARTED_BY: ${{ toJSON(github.event.workflow_run) }}\n"));
    assert!(step.contains(
        "--jq '.workflow_runs + [env.STARTED_BY | fromjson | values] | max_by(.run_number) // {} "
    ));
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
    // The query must ask for passed push runs on main, not any run of ci.
    fs::write(
        &gh,
        "#!/bin/sh\ncase \"$1 $2\" in\n  \"api repos/owner/repo/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&\"*) test -n \"$RUN\" || exit 1; echo \"$RUN\" ;;\n  \"release view\") test -n \"$PUBLISHED\" || exit 1; echo \"Rolling nightly build from main ($PUBLISHED).\" ;;\n  *) exit 2 ;;\nesac\n",
    )?;
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755))?;
    let base_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let output = root.join("output");
    let gate = |run: &str,
                published: &str,
                force: &str|
     -> Result<(bool, String), Box<dyn std::error::Error>> {
        fs::write(&output, "")?;
        let result = Command::new("bash")
            .args(["-c", &script])
            .env("PATH", format!("{}:{base_path}", root.display()))
            .env("GITHUB_REPOSITORY", "owner/repo")
            .env("GITHUB_OUTPUT", &output)
            .env("RUN", run)
            .env("PUBLISHED", published)
            .env("FORCE", force)
            .output()?;
        Ok((result.status.success(), fs::read_to_string(&output)?))
    };

    let run = format!("{SHA} {URL}");
    let build = (
        true,
        format!("sha={SHA}\nbuild=nightly 0123456\nurl={URL}\n"),
    );
    assert_eq!(gate(&run, OLDER, "false")?, build);
    assert_eq!(gate(&run, "", "false")?, build, "no nightly yet");
    assert_eq!(gate(&run, SHA, "true")?, build, "started by hand");
    // No commit to build: the other jobs are skipped.
    assert_eq!(gate(&run, SHA, "false")?, (true, String::new()));
    // No CI run passed, and `gh` itself fails.
    assert_eq!(gate(" ", OLDER, "false")?, (false, String::new()));
    assert_eq!(gate("", OLDER, "false")?, (false, String::new()));
    Ok(())
}
