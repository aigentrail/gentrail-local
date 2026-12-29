use super::hooks::status_line_hint;
use super::{
    HistoryImportTarget, SaasAction, check_step, scan_inputs, write_json, write_output, write_text,
};
use gentrail_local::{
    fix, hooks,
    saas::ImportAgent,
    scan,
    scope::{Mode, Scope},
};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) fn run_history_import(
    agent: HistoryImportTarget,
    connection: Option<fix::Agent>,
    scope: Scope,
    options: gentrail_local::saas::ImportOptions,
    json: bool,
    home: Option<PathBuf>,
) -> Result<ExitCode, String> {
    let (home, _) = scan_inputs(home, None)?;
    // A terminal upload error still has a useful partial receipt. Keep
    // numeric acknowledgements separate from the diagnostic on stderr.
    let progress = ImportProgressView::new(!json && !options.dry_run);
    let rejected = match agent {
        HistoryImportTarget::Builtin(ImportAgent::One(agent)) => {
            let progress_cb = progress.callback(agent.name());
            let last = Mutex::new(None);
            let remember = |p: gentrail_local::saas::ImportProgress| {
                *last.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
            };
            let result = gentrail_local::saas::import_history_in_scope(
                &home,
                agent,
                &options,
                if json {
                    Some(&remember)
                } else {
                    progress_cb.as_deref()
                },
                std::time::SystemTime::now(),
                &scope,
            );
            progress.finish();
            let report = match result {
                Ok(report) => report,
                Err(error) => {
                    if json && let Some(p) = last.into_inner().unwrap_or_else(|e| e.into_inner()) {
                        write_json(&gentrail_local::saas::InterruptedImport::new(
                            agent,
                            p,
                            String::new(),
                        ))?;
                    }
                    return Err(error);
                }
            };
            if json {
                write_json(&report)?;
            } else {
                write_output(import_text(&report).as_bytes())?;
                write_coverage(&report)?;
                write_import_hint(&home, agent, &scope, &report)?;
            }
            report.spans_rejected
        }
        HistoryImportTarget::Custom(harness_id) => {
            let conn_agent = match connection {
                Some(agent) => agent,
                None if options.dry_run => fix::Agent::Claude,
                None => {
                    let connected: Vec<fix::Agent> = fix::Agent::ALL
                        .into_iter()
                        .filter(|a| {
                            gentrail_local::saas::Connection::load(&home, *a)
                                .ok()
                                .flatten()
                                .is_some()
                        })
                        .collect();
                    match connected.as_slice() {
                        [only] => *only,
                        [] => {
                            return Err(format!(
                                "no SaaS connection configured to upload custom harness '{harness_id}'. Pass --connection <agent> after `gentrail saas login`."
                            ));
                        }
                        _ => {
                            return Err(format!(
                                "multiple SaaS connections configured. Pass --connection claude|codex|pi|omp|agy for custom harness '{harness_id}'."
                            ));
                        }
                    }
                }
            };
            let progress_cb = progress.callback(&harness_id);
            let result = gentrail_local::saas::import_custom_history_in_scope(
                &home,
                &harness_id,
                conn_agent,
                &options,
                progress_cb.as_deref(),
                std::time::SystemTime::now(),
                &scope,
            );
            progress.finish();
            let report = result?;
            if json {
                write_json(&report)?;
            } else {
                write_output(import_text(&report).as_bytes())?;
                write_coverage(&report)?;
            }
            report.spans_rejected
        }
        HistoryImportTarget::Builtin(ImportAgent::All) => {
            let progress_cb = progress.multi_callback();
            let result = gentrail_local::saas::import_all_history_in_scope(
                &home,
                &options,
                progress_cb.as_deref(),
                std::time::SystemTime::now(),
                &scope,
            );
            progress.finish();
            let multi = result?;
            if json {
                write_json(&multi)?;
            } else {
                for report in &multi.reports {
                    write_output(import_text(report).as_bytes())?;
                    write_coverage(report)?;
                }
                if multi.dry_run {
                    write_text!(
                        "Total (all, {}): {} session(s), {} tool call(s), {} model usage record(s) across {} harness(es).\n",
                        window_label(multi.window_days),
                        multi.sessions_found(),
                        multi.tool_calls_found(),
                        multi.usage_records_found(),
                        multi
                            .reports
                            .iter()
                            .filter(|r| r.sessions_found > 0)
                            .count(),
                    )?;
                }
                write_unconnected(&multi)?;
            }
            if let Some(error) = multi.error() {
                return Err(error);
            }
            multi.spans_rejected()
        }
    };
    if rejected > 0 {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_setup(
    agent: ImportAgent,
    mode: Option<Mode>,
    scope: Scope,
    import: Option<bool>,
    strip_args: bool,
    login_timeout: Option<u64>,
    server: Option<String>,
    home: Option<PathBuf>,
) -> Result<ExitCode, String> {
    let explicit_home = home.is_some();
    let (home, _) = scan_inputs(home, None)?;
    let agents: Vec<fix::Agent> = match agent {
        ImportAgent::One(single) => vec![single],
        ImportAgent::All => discover_setup_agents(&home),
    };
    if agents.is_empty() {
        return Err(
            "no supported local agents detected. Specify one with --agent claude|codex|pi|omp|agy"
                .into(),
        );
    }
    let mut any_pending = false;
    let mut any_configured = false;
    let mut any_needs_import_answer = false;
    let mut any_partial = false;
    let multi = agents.len() > 1;
    for target_agent in agents {
        let mut conn = match gentrail_local::saas::Connection::load(&home, target_agent)? {
            Some(existing) => {
                if server
                    .as_ref()
                    .is_some_and(|url| !existing.matches_server(url))
                {
                    return Err("saved connection uses another server. Run saas login for the requested server before setup".into());
                }
                existing
            }
            None => match gentrail_local::saas::desktop_login_with_timeout(
                &home,
                target_agent,
                server.as_deref().unwrap_or("https://app.gentrail.ai"),
                login_timeout,
                |url| {
                    let mut err = std::io::stderr().lock();
                    let _ = writeln!(
                        err,
                        "Open this link in your browser to approve ({}):\n  {url}",
                        target_agent.name()
                    );
                    let _ = err.flush();
                },
            ) {
                Ok(conn) => conn,
                Err(err)
                    if err.starts_with("desktop connection expired")
                        || err.starts_with("desktop connection approval pending") =>
                {
                    let _ = writeln!(std::io::stderr().lock(), "gentrail: {err}");
                    any_pending = true;
                    if !multi {
                        write_output(b"gentrail setup status: approval-pending\n")?;
                        return Ok(ExitCode::from(2));
                    }
                    continue;
                }
                Err(err) => return Err(err),
            },
        };
        gentrail_local::saas::verify_setup_access(&home, &mut conn)?;
        let hook_agent = hooks::Agent::parse(target_agent.name())?;
        let hook_home = explicit_home.then_some(home.as_path());
        // Reconnecting an installed hook must not start blocking calls.
        let kept = match mode {
            None => hooks::status(hook_agent, &scope, hook_home).and_then(|row| row.mode),
            Some(_) => None,
        };
        let mode = mode.or(kept).unwrap_or(Mode::Enforce);
        hooks::install_saas(hook_agent, &scope, mode, hook_home)?;
        let kept = if kept == Some(Mode::Observe) {
            " Kept the installed observe mode. Add --mode enforce to change it."
        } else {
            ""
        };
        write_text!(
            "SaaS hook configured for {} ({} mode, {} scope).{kept} {}\n",
            target_agent.name(),
            mode.name(),
            scope.name(),
            hooks::reload_step(hook_agent)
        )?;
        gentrail_local::saas::refresh_policy(&home, target_agent, &conn);
        any_configured = true;
        write_output(status_line_hint(target_agent, hook_home).as_bytes())?;
        if !multi {
            write_output(check_step(&scope, hook_home).as_bytes())?;
        }
        match setup_history(&home, target_agent, &scope, import, strip_args, !multi)? {
            SetupHistoryOutcome::Complete => {}
            SetupHistoryOutcome::NeedsImportAnswer => any_needs_import_answer = true,
            SetupHistoryOutcome::Partial => any_partial = true,
        }
    }
    if multi {
        if any_configured {
            let hook_home = explicit_home.then_some(home.as_path());
            write_output(check_step(&scope, hook_home).as_bytes())?;
        }
        if any_pending {
            write_output(b"gentrail setup status: approval-pending\n")?;
            return Ok(ExitCode::from(2));
        }
        if any_partial {
            write_output(b"gentrail setup status: import-partial\n")?;
            return Ok(ExitCode::from(2));
        }
        if any_needs_import_answer {
            write_output(b"gentrail setup status: needs-import-answer\n")?;
            return Ok(ExitCode::SUCCESS);
        }
        write_output(b"gentrail setup status: complete\n")?;
        return Ok(ExitCode::SUCCESS);
    }
    Ok(if any_partial {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

pub(crate) fn run_saas(action: SaasAction) -> Result<ExitCode, String> {
    match action {
        SaasAction::Login {
            agent,
            server,
            home,
        } => {
            let explicit_home = home.clone();
            let home = home.or_else(hooks::user_home).ok_or("HOME is not set")?;
            let conn = gentrail_local::saas::desktop_login(&home, agent, &server, |url| {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "Open this link in your browser to approve:\n  {url}"
                );
            })?;
            let out = format!(
                "Saved credentials for {} at {}. Hook settings unchanged.\n{}",
                agent.name(),
                conn.endpoint,
                check_step(&Scope::User, explicit_home.as_deref()),
            );
            write_output(out.as_bytes())?;
        }
        SaasAction::Connect {
            agent,
            server,
            api_key,
            ingest,
            when_unreachable,
            home,
        } => {
            let explicit_home = home.clone();
            let (home, _) = scan_inputs(home, None)?;
            let mut conn = gentrail_local::saas::Connection::new(
                agent,
                &server,
                &api_key,
                ingest.as_deref(),
                when_unreachable,
            )?;
            gentrail_local::saas::bind_access(&mut conn)?;
            let path = conn.save(&home)?;
            write_text!(
                "Saved credentials for {} at {} ({}). Hook settings unchanged.\n{}",
                agent.name(),
                conn.endpoint,
                path.display(),
                check_step(&Scope::User, explicit_home.as_deref())
            )?;
            write_output(status_line_hint(agent, explicit_home.as_deref()).as_bytes())?;
        }
        SaasAction::Sync {
            agent,
            scope,
            home,
            end,
            options,
        } => {
            let (home, end) = scan_inputs(home, end)?;
            let end = scan::window_end(end)?;
            let progress = ImportProgressView::new(!options.dry_run);
            let rejected = match agent {
                ImportAgent::One(agent) => {
                    let progress_cb = progress.callback(agent.name());
                    let result = gentrail_local::saas::sync_sessions_with_options(
                        &home,
                        end,
                        &scope,
                        agent,
                        &options,
                        progress_cb.as_deref(),
                    );
                    progress.finish();
                    let report = result?;
                    write_output(sync_text(&report).as_bytes())?;
                    write_coverage(&report)?;
                    write_import_hint(&home, agent, &scope, &report)?;
                    report.spans_rejected
                }
                ImportAgent::All => {
                    let progress_cb = progress.multi_callback();
                    let result = gentrail_local::saas::sync_all_sessions_with_options(
                        &home,
                        end,
                        &scope,
                        &options,
                        progress_cb.as_deref(),
                    );
                    progress.finish();
                    let multi = result?;
                    for report in &multi.reports {
                        write_output(sync_text(report).as_bytes())?;
                        write_coverage(report)?;
                    }
                    write_unconnected(&multi)?;
                    if let Some(error) = multi.error() {
                        return Err(error);
                    }
                    multi.spans_rejected()
                }
            };
            if rejected > 0 {
                return Ok(ExitCode::from(2));
            }
        }
        SaasAction::Status { agent, home } => {
            let explicit_home = home.is_some();
            let (home, _) = scan_inputs(home, None)?;
            let connections = match agent {
                Some(agent) => gentrail_local::saas::Connection::load(&home, agent)?
                    .into_iter()
                    .collect(),
                None => gentrail_local::saas::Connection::list(&home)?,
            };
            if connections.is_empty() {
                write_output(b"No SaaS connections configured.\n")?;
            } else {
                let hook_home = explicit_home.then_some(home.as_path());
                for conn in connections {
                    let hook_agent = hooks::Agent::parse(&conn.client)?;
                    write_text!(
                        "{}  {}  (agent: {}, ingest: {}, when_unreachable: {}, SaaS user hook: {})\n",
                        conn.client,
                        conn.endpoint,
                        conn.agent_id,
                        conn.trace_url(),
                        conn.when_unreachable.as_str(),
                        hooks::saas_status(hook_agent, hook_home)
                    )?;
                    if let Some(upgrade) = hooks::status(hook_agent, &Scope::User, hook_home)
                        .and_then(|row| hooks::upgrade(&row, &home, explicit_home))
                    {
                        write_output(upgrade.render_text().as_bytes())?;
                    }
                }
            }
        }
        SaasAction::Disconnect { agent, home } => {
            let (home, _) = scan_inputs(home, None)?;
            if gentrail_local::saas::Connection::remove(&home, agent)? {
                write_text!("Disconnected {}.\n", agent.name())?;
            } else {
                write_text!("No SaaS connection found for {}.\n", agent.name())?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn window_label(days: Option<u32>) -> String {
    days.map_or_else(|| "all history".to_owned(), |d| format!("last {d}d"))
}

fn import_text(report: &gentrail_local::saas::HistoryImportReport) -> String {
    let window = window_label(report.window_days);
    let sessions = report.session_summary();
    if report.dry_run {
        format!(
            "Dry run ({}, {window}): {sessions}, {} tool call(s), {} model usage record(s) ready to import.\n",
            report.agent, report.tool_calls_found, report.usage_records_found,
        )
    } else {
        format!(
            "History spans: {} ({} tool call(s), {} usage record(s) across {sessions}, {window}) for {} in {} batch(es).\n",
            report.span_summary(),
            report.tool_calls_found,
            report.usage_records_found,
            report.agent,
            report.batches_sent
        )
    }
}

fn sync_text(report: &gentrail_local::saas::HistoryImportReport) -> String {
    let totals = if report.dry_run {
        format!(
            "Dry run: {} tool calls, {} usage records",
            report.tool_calls_found, report.usage_records_found
        )
    } else {
        format!("OTLP spans: {}", report.span_summary())
    };
    let incomplete = match report.sessions_incomplete {
        0 => String::new(),
        n => format!(", {n} incomplete"),
    };
    format!(
        "{} · {totals} ({} sessions resumed{incomplete}).\n",
        report.agent, report.sessions_skipped_resumed
    )
}

/// Accounts for every history file, and after a resume for every span.
fn write_file_totals(report: &gentrail_local::saas::HistoryImportReport) -> Result<(), String> {
    if let Some(line) = report.conflict_summary() {
        write_output(format!("{line}\n").as_bytes())?;
    }
    if let Some(line) = report.coverage.summary(&report.agent, report.dry_run) {
        write_output(format!("{line}\n").as_bytes())?;
    }
    if report.coverage.already_imported > 0 {
        write_text!(
            "All spans ({}): {}. This run submitted {}, and earlier runs uploaded {} from the files already imported.\n",
            report.agent,
            report.spans_submitted + report.spans_already_imported,
            report.spans_submitted,
            report.spans_already_imported,
        )?;
    }
    Ok(())
}

fn write_coverage(report: &gentrail_local::saas::HistoryImportReport) -> Result<(), String> {
    write_file_totals(report)?;
    if let Some(requests) = &report.supporting_requests {
        let summary = requests.summary(&report.agent);
        write_output(summary.as_bytes())?;
        if !summary.is_empty() && report.coverage.already_imported > 0 {
            write_output(
                b"Files already imported were not compared. Use --dry-run to compare all files.\n",
            )?;
        }
    }
    Ok(())
}

fn write_import_hint(
    home: &Path,
    agent: fix::Agent,
    scope: &Scope,
    report: &gentrail_local::saas::HistoryImportReport,
) -> Result<(), String> {
    match gentrail_local::saas::empty_import_hint(home, agent, scope, report) {
        Some(hint) => write_text!("{hint}\n"),
        None => Ok(()),
    }
}

fn write_unconnected(multi: &gentrail_local::saas::MultiHistoryImportReport) -> Result<(), String> {
    match multi.unconnected() {
        Some(agents) => write_text!(
            "Skipped unconnected agents with local sessions: {agents}. Connect them with `gentrail saas login --agent <name>`.\n"
        ),
        None => Ok(()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProgressStyle {
    Off,
    /// Redraws a few lines in place.
    Terminal,
    /// Adds a line now and then, so that a long import in a log looks alive.
    Log,
}

/// Import progress on stderr. Standard output only gets the final report.
struct ImportProgressView {
    style: ProgressStyle,
    /// Time of the last update and the lines it left on the terminal.
    last: Mutex<(Instant, usize)>,
}

impl ImportProgressView {
    const REDRAW_EVERY: Duration = Duration::from_millis(120);
    const LOG_EVERY: Duration = Duration::from_secs(30);

    fn new(show: bool) -> Self {
        let style = if !show {
            ProgressStyle::Off
        } else if std::io::stderr().is_terminal()
            && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
        {
            ProgressStyle::Terminal
        } else {
            ProgressStyle::Log
        };
        Self {
            style,
            last: Mutex::new((Instant::now(), 0)),
        }
    }

    fn update(&self, label: &str, p: gentrail_local::saas::ImportProgress) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let (at, drawn) = *last;
        let mut stderr = std::io::stderr().lock();
        if self.style == ProgressStyle::Log {
            if at.elapsed() >= Self::LOG_EVERY {
                let _ = writeln!(stderr, "{}.", p.lines(label).join(". "));
                *last = (Instant::now(), 0);
            }
        } else if drawn == 0 || at.elapsed() >= Self::REDRAW_EVERY {
            // A full last column would wrap on some terminals.
            let width = match crossterm::terminal::size() {
                Ok((columns, _)) if columns > 0 => columns.max(20),
                _ => 80,
            };
            let block = p.block(label, usize::from(width) - 1);
            let _ = write!(stderr, "{}{}", erase(drawn), block.join("\n"));
            let _ = stderr.flush();
            *last = (Instant::now(), block.len());
        }
    }

    fn callback<'a>(
        &'a self,
        label: &'a str,
    ) -> Option<Box<dyn Fn(gentrail_local::saas::ImportProgress) + Sync + 'a>> {
        (self.style != ProgressStyle::Off)
            .then(|| Box::new(move |p| self.update(label, p)) as Box<dyn Fn(_) + Sync>)
    }

    fn multi_callback(
        &self,
    ) -> Option<Box<dyn Fn(fix::Agent, gentrail_local::saas::ImportProgress) + Sync + '_>> {
        (self.style != ProgressStyle::Off).then(|| {
            Box::new(|agent: fix::Agent, p| self.update(agent.name(), p))
                as Box<dyn Fn(_, _) + Sync>
        })
    }

    /// Clears the terminal lines, so that only the report stays.
    fn finish(&self) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let _ = write!(std::io::stderr().lock(), "{}", erase(last.1));
        last.1 = 0;
    }
}

/// Returns to the start of the last `lines` lines and clears them.
fn erase(lines: usize) -> String {
    match lines {
        0 => String::new(),
        1 => "\r\x1b[J".to_owned(),
        _ => format!("\r\x1b[{}A\x1b[J", lines - 1),
    }
}

enum SetupHistoryOutcome {
    Complete,
    NeedsImportAnswer,
    Partial,
}

fn discover_setup_agents(home: &Path) -> Vec<fix::Agent> {
    let installed: Vec<fix::Agent> = fix::detect(std::env::var_os("PATH").as_deref())
        .into_iter()
        .map(|entry| entry.agent)
        .collect();
    let with_sessions: Vec<fix::Agent> =
        gentrail_local::saas::discover_local_session_counts(home, None)
            .into_iter()
            .filter_map(|(agent, count)| (count > 0).then_some(agent))
            .collect();
    fix::Agent::ALL
        .into_iter()
        .filter(|agent| {
            installed.contains(agent)
                || with_sessions.contains(agent)
                || gentrail_local::saas::Connection::load(home, *agent)
                    .ok()
                    .flatten()
                    .is_some()
        })
        .collect()
}

fn setup_history(
    home: &Path,
    agent: fix::Agent,
    scope: &Scope,
    import: Option<bool>,
    strip_args: bool,
    emit_status_line: bool,
) -> Result<SetupHistoryOutcome, String> {
    if import == Some(false) {
        write_output(b"Skipped history import.\n")?;
        if emit_status_line {
            write_output(b"gentrail setup status: complete\n")?;
        }
        return Ok(SetupHistoryOutcome::Complete);
    }

    // Never upload when the caller hasn't explicitly opted in.
    let options = gentrail_local::saas::ImportOptions {
        dry_run: import.is_none(),
        strip_args,
        ..Default::default()
    };
    let progress = ImportProgressView::new(!options.dry_run);
    let progress_cb = progress.callback(agent.name());
    let result = gentrail_local::saas::import_history_in_scope(
        home,
        agent,
        &options,
        progress_cb.as_deref(),
        std::time::SystemTime::now(),
        scope,
    );
    progress.finish();
    let report =
        result.map_err(|e| format!("SaaS hook configured, history processing failed: {e}"))?;
    if options.dry_run {
        if report.sessions_found > 0 {
            write_text!(
                "Last 30 days ({}) · Sessions found: {} · Tool calls: {}. No history uploaded.\nRun setup again with --import yes to send model usage and tool calls with masked arguments (add --strip-args for metadata-only), or --import no to skip.\n",
                agent.name(),
                report.sessions_found,
                report.tool_calls_found,
            )?;
            if emit_status_line {
                write_output(b"gentrail setup status: needs-import-answer\n")?;
            }
            return Ok(SetupHistoryOutcome::NeedsImportAnswer);
        }
        write_output(b"No new sessions found in the last 30 days.\n")?;
    } else {
        write_text!(
            "History spans ({}): {}. Sessions resumed: {}.\n",
            agent.name(),
            report.span_summary(),
            report.sessions_skipped_resumed,
        )?;
        write_file_totals(&report)?;
        if report.spans_rejected > 0 {
            write_output(
                b"The server rejected some history. Review the rejected spans before retrying.\n",
            )?;
            if emit_status_line {
                write_output(b"gentrail setup status: import-partial\n")?;
            }
            return Ok(SetupHistoryOutcome::Partial);
        }
        if report.spans_unverified > 0 {
            return Err(
                "The server did not confirm storage. Check the collector before retrying.".into(),
            );
        }
    }
    if emit_status_line {
        write_output(b"gentrail setup status: complete\n")?;
    }
    Ok(SetupHistoryOutcome::Complete)
}
