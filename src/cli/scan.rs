use super::{ScanFormat, scan_inputs, write_json, write_output};
use gentrail_local::{analysis, connect, fix, hooks, scan, scope::Scope};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

struct ProgressState {
    emitted_any: bool,
    last_emit: Instant,
    last_source: Option<gentrail_local::report::Source>,
}

struct ScanProgressReporter {
    started: Instant,
    immediate: bool,
    state: Mutex<ProgressState>,
}

impl ScanProgressReporter {
    fn new(force_progress: bool) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            immediate: force_progress || std::io::stderr().is_terminal(),
            state: Mutex::new(ProgressState {
                emitted_any: false,
                last_emit: now,
                last_source: None,
            }),
        }
    }

    fn emit_line(state: &mut ProgressState, line: &str) {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
        let _ = stderr.flush();
        state.emitted_any = true;
        state.last_emit = Instant::now();
    }

    fn start(&self, scope: &Scope) {
        if !self.immediate {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            Self::emit_line(
                &mut state,
                &format!("gentrail: scanning {} scope...", scope.name()),
            );
        }
    }

    fn on_scan(&self, update: scan::ScanProgress) {
        let elapsed = self.started.elapsed();
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if !self.immediate && !state.emitted_any && elapsed < Duration::from_secs(2) {
            return;
        }
        let source_changed = state.last_source != Some(update.source);
        let interval = Duration::from_secs(if self.immediate { 2 } else { 5 });
        let should_emit = !state.emitted_any
            || (source_changed
                && (self.immediate || state.last_emit.elapsed() >= Duration::from_secs(1)))
            || state.last_emit.elapsed() >= interval;
        if !should_emit {
            return;
        }
        state.last_source = Some(update.source);
        let source_name = update.source.identity().0;
        Self::emit_line(
            &mut state,
            &format!(
                "gentrail: reading {source_name} ({} files, {:.1}s)...",
                update.files_scanned,
                elapsed.as_secs_f64()
            ),
        );
    }

    fn reviewing(&self, agent: &str) {
        if let Ok(mut state) = self.state.lock()
            && (self.immediate || state.emitted_any)
        {
            Self::emit_line(&mut state, &format!("gentrail: reviewing with {agent}..."));
        }
    }

    fn finish(&self, files: u32, skipped: u32) {
        if let Ok(mut state) = self.state.lock()
            && (self.immediate || state.emitted_any)
        {
            Self::emit_line(
                &mut state,
                &format!(
                    "gentrail: scanned {files} files in {:.1}s ({skipped} skipped)",
                    self.started.elapsed().as_secs_f64()
                ),
            );
        }
    }
}

pub(crate) fn run_doctor(
    scope: Scope,
    home: Option<PathBuf>,
    online: bool,
    json: bool,
) -> Result<(), String> {
    let (home, _) = scan_inputs(home, None)?;
    let report = gentrail_local::doctor::run(&home, &scope, online);
    if json {
        write_json(&report)?;
    } else {
        write_output(report.render_text().as_bytes())?;
    }
    if report.status == gentrail_local::doctor::CheckStatus::Error {
        return Err("doctor found one or more errors".to_owned());
    }
    Ok(())
}

pub(crate) fn run_feedback(
    output: PathBuf,
    scope: Scope,
    home: Option<PathBuf>,
    note: Option<String>,
    stdout: bool,
) -> Result<(), String> {
    let (home, _) = scan_inputs(home, None)?;
    let bundle = gentrail_local::feedback::build_bundle(&home, &scope, note.as_deref())?;
    if stdout {
        write_json(&bundle)?;
    } else {
        let encoded = serde_json::to_vec_pretty(&bundle)
            .map_err(|e| format!("encode feedback bundle: {e}"))?;
        std::fs::write(&output, encoded)
            .map_err(|e| format!("write feedback bundle {}: {e}", output.display()))?;
        let msg = format!(
            "Saved redacted feedback bundle to {} (no raw transcripts, nothing uploaded).\nReview and edit the tester_feedback fields before sharing.\n",
            output.display()
        );
        write_output(msg.as_bytes())?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_scan(
    home: Option<PathBuf>,
    end: Option<String>,
    scope: Scope,
    selection: Option<hooks::Selection>,
    format: Option<ScanFormat>,
    recommendations: bool,
    reviewer: Option<fix::Agent>,
    progress: bool,
) -> Result<(), String> {
    let (home, end) = scan_inputs(home, end)?;
    let end = scan::window_end(end)?;
    let selected_source = match selection {
        Some(hooks::Selection::One(agent)) => Some([agent.source()]),
        Some(hooks::Selection::All) | None => None,
    };
    let sources = selected_source.as_ref().map(|s| s.as_slice());
    let format = format.unwrap_or_else(|| {
        if std::io::stdout().is_terminal() {
            ScanFormat::Text
        } else {
            ScanFormat::Json
        }
    });
    match format {
        ScanFormat::Text => {
            let (result, review_outcome) =
                run_analyzed_scan(&home, end, &scope, sources, reviewer, progress)?;
            let mut text = result.plain_text(&scope);
            let any_saas = gentrail_local::saas::Connection::list(&home)
                .map(|list| !list.is_empty())
                .unwrap_or(false);
            if !any_saas {
                text.push_str(
                    "\nOptional: connect to Gentrail SaaS for org dashboards and shared policies with `gentrail setup --agent NAME`.\n",
                );
            }
            write_output(text.as_bytes())?;
            review_result(review_outcome)
        }
        ScanFormat::Json if recommendations => {
            let (result, review_outcome) =
                run_analyzed_scan(&home, end, &scope, sources, reviewer, progress)?;
            let summary = result.summary_json();
            let mut val = serde_json::to_value(&result)
                .map_err(|e| format!("serialize scan analysis: {e}"))?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("summary".to_owned(), summary);
                obj.insert("usage".to_owned(), result.report.usage_json());
                obj.insert(
                    "diagnostics".to_owned(),
                    serde_json::to_value(gentrail_local::diagnostics::ConfigDiagnostics::collect(
                        &home,
                    ))
                    .unwrap_or_else(|_| serde_json::json!({})),
                );
                obj.insert(
                    "reviewer".to_owned(),
                    serde_json::to_value(&review_outcome).unwrap_or_else(|_| serde_json::json!({})),
                );
            }
            result.report.add_local_counts(&mut val);
            result.add_about_json(&mut val);
            write_json(&val)?;
            review_result(review_outcome)
        }
        ScanFormat::Json => {
            // The suggestions get the numbers of this scan too. Numbers of a future
            // date would keep out those of the scans before it.
            let stored =
                if end <= chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()) {
                    if progress {
                        run_analyzed_scan(&home, end, &scope, sources, None, true)
                            .map(|(result, _)| result)
                    } else {
                        scan::analyze_sources(&home, end, &scope, sources)
                    }
                    .map(|result| result.report)
                } else {
                    scan::scan_cached_sources(&home, end, &scope, sources)
                };
            // The output needs only the counts, not the state of the suggestions.
            let report = match stored {
                Ok(report) => report,
                Err(error) => {
                    let report = scan::scan_cached_sources(&home, end, &scope, sources)?;
                    eprintln!("warning: not all numbers could be stored: {error}");
                    report
                }
            };
            write_json(&report.with_usage())
        }
    }
}

fn run_analyzed_scan(
    home: &Path,
    end: chrono::DateTime<chrono::Utc>,
    scope: &Scope,
    sources: Option<&[gentrail_local::report::Source]>,
    reviewer: Option<fix::Agent>,
    progress: bool,
) -> Result<(analysis::Analysis, fix::ReviewOutcome), String> {
    // Only `--reviewer` starts an agent. It can read session logs and costs
    // usage, so the agent that the TUI saved is no reason to start one here.
    let installed = reviewer
        .map(|agent| fix::select(&fix::reviewers(), Some(agent)))
        .transpose()?;

    let reporter = ScanProgressReporter::new(progress);
    reporter.start(scope);
    let mut result = scan::analyze_sources_with_progress(home, end, scope, sources, &|update| {
        reporter.on_scan(update);
    })?;
    let review_outcome = match installed {
        None => fix::ReviewOutcome::Disabled,
        Some(installed) => {
            reporter.reviewing(installed.agent.name());
            fix::enrich_analysis(&mut result, home, &installed, &AtomicBool::new(false))
        }
    };
    let skipped = result
        .report
        .coverage
        .bounded
        .as_ref()
        .map_or(0, |limits| limits.skipped_files);
    reporter.finish(result.report.coverage.files, skipped);
    Ok((result, review_outcome))
}

/// Fails the command after its output, which still has the local suggestions.
fn review_result(outcome: fix::ReviewOutcome) -> Result<(), String> {
    match outcome {
        fix::ReviewOutcome::Failed { agent, error } => Err(format!(
            "reviewer {agent} failed: {error}. The suggestions are from the local scan"
        )),
        _ => Ok(()),
    }
}

pub(crate) fn run_fix(
    home: Option<PathBuf>,
    end: Option<String>,
    scope: Scope,
    agent: Option<fix::Agent>,
    dry_run: bool,
    recommendation: Option<String>,
) -> Result<(), String> {
    // The preview path never detects, probes, or spawns a harness.
    let installed = if dry_run {
        None
    } else {
        Some(fix::select(
            &fix::detect(std::env::var_os("PATH").as_deref()),
            agent,
        )?)
    };
    let (home, end) = scan_inputs(home, end)?;
    let end = scan::window_end(end)?;
    let handoff = if let Some(id) = recommendation {
        let result = scan::analyze(&home, end, &scope)?;
        let item = result
            .recommendations
            .iter()
            .find(|item| item.id == id && item.state == analysis::State::Open)
            .ok_or(if id.starts_with(engine::llm_scan::ID_PREFIX) {
                "The suggestions of a reviewer are not saved, so fix cannot find them. It takes the IDs of the local suggestions: gentrail scan --recommendations"
            } else {
                "No open recommendation with that ID in this scope."
            })?;
        let Some(agent) = installed else {
            return write_output(fix::recommendation_prompt(item).as_bytes());
        };
        fix::Handoff::for_recommendation(agent, item, &scope)
    } else {
        let report = scan::scan_scoped(&home, end, &scope)?;
        let Some(agent) = installed else {
            return write_output(fix::prompt(&report, &scope).as_bytes());
        };
        fix::Handoff::new(agent, &report, &scope)
    };
    writeln!(
        std::io::stderr().lock(),
        "Starting {} with an aggregate-only prompt. The agent can use its own permissions, tools and provider.",
        handoff.agent().name()
    )
    .map_err(|_| "cannot write agent notice")?;
    fix::launch(&handoff)
}

pub(crate) fn run_connect(
    home: Option<PathBuf>,
    end: Option<String>,
    scope: Scope,
    options: connect::Options,
    history_target: Option<String>,
) -> Result<(), String> {
    let (home, end) = scan_inputs(home, end)?;
    let report = scan::scan_cached(&home, scan::window_end(end)?, &scope)?;
    let mut console = connect::Console {
        input: &mut std::io::stdin().lock(),
        preview: &mut std::io::stdout().lock(),
        notice: &mut std::io::stderr().lock(),
    };
    if let Some(target) = history_target {
        connect::export_history(&home, &target, options, &mut console)
    } else {
        connect::run(&report, options, &mut console)
    }
}

pub(crate) fn run_recommendations(home: Option<PathBuf>, json: bool) -> Result<(), String> {
    let (home, _) = scan_inputs(home, None)?;
    workspace_recommendations(&home, json)
}

/// Shows the list and the state. It has no way to approve: an agent could
/// approve text for itself.
fn workspace_recommendations(home: &Path, json: bool) -> Result<(), String> {
    let view = gentrail_local::saas::suggestions::open(home)?;
    if json {
        return write_json(&serde_json::json!({
            "schema_version": 1,
            "signed_in": view.signed_in,
            "problem": view.problem.map(|problem| problem.text()),
            "suggestions": view.entries.iter().map(|entry| {
                let item = entry.recommendation();
                let [(_, here), (_, theirs)] = entry.counts();
                serde_json::json!({
                    // An unknown suggestion shows nothing that the workspace wrote.
                    "id": item.as_ref().map(|item| &item.id),
                    "agent": item.as_ref().map(|item| &item.agent),
                    "title": item.as_ref().map(|item| item.suggestion()),
                    "status": entry.status(),
                    "state": entry.state_text(),
                    "sent": entry.sent,
                    "this_computer": here,
                    "workspace": theirs,
                    "rule_version": {
                        "this_computer": entry.evidence().rule_version,
                        "workspace": entry.theirs.as_ref().map(|theirs| theirs.evidence.rule_version),
                    },
                    "confidence": {
                        "this_computer": entry.confidence(),
                        "workspace": entry.theirs.as_ref().and_then(|theirs| theirs.confidence.as_ref()),
                    },
                    "usd_per_month": entry.theirs.as_ref().and_then(|theirs| theirs.usd_per_month),
                    "result": entry.outcome_text(),
                })
            }).collect::<Vec<_>>(),
        }));
    }
    let mut text = String::new();
    if !view.signed_in {
        text.push_str(gentrail_local::saas::suggestions::Problem::SignIn.text());
        text.push('\n');
    } else {
        if let Some(problem) = view.problem {
            text.push_str(problem.text());
            text.push('\n');
        }
        if view.unsent() {
            text.push_str("Some changes are not sent yet. They are sent the next time.\n");
        }
        if view.entries.is_empty() && view.problem.is_none() {
            text.push_str("Nothing was sent to this computer.\n");
        }
        for entry in &view.entries {
            match entry.recommendation() {
                Some(item) => {
                    text.push_str(&format!(
                        "{}  {} · {}\n  {}\n",
                        item.id,
                        item.agent,
                        item.suggestion(),
                        entry.state_text()
                    ));
                    for (label, count) in entry.counts().into_iter().chain(entry.details()) {
                        text.push_str(&format!("  {label}: {count}\n"));
                    }
                    if let Some(result) = entry.outcome_text() {
                        text.push_str(&format!("  Result: {result}\n"));
                    }
                }
                None => {
                    text.push_str(entry.state_text());
                    text.push('\n');
                }
            }
        }
        if !view.entries.is_empty() {
            text.push_str("To review one, run gentrail, open Suggestions and press w.\n");
        }
    }
    write_output(text.as_bytes())
}
