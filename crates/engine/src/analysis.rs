//! Local recommendations use fixed rules and counters, never transcript text.
use crate::about::{About, Counter, Subject};
use crate::events::Event;
use crate::report::{Report, Source, format_count};
use crate::scope::Scope;
pub(crate) use crate::taxonomy::Pattern;
pub use crate::taxonomy::{
    Evidence, Goal, Operation, Recommendation, SharedKind, State, TestEnvironment,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Analysis {
    #[serde(flatten)]
    pub report: Report,
    pub recommendations: Vec<Recommendation>,
    #[serde(skip)]
    pub sessions_by_agent: BTreeMap<Source, u32>,
    #[serde(skip)]
    pub ranking: crate::preferences::Ranking,
    /// What the suggestions are about, by their identifier.
    #[serde(skip)]
    pub about: BTreeMap<String, About>,
}

impl std::ops::Deref for Analysis {
    type Target = Report;
    fn deref(&self) -> &Report {
        &self.report
    }
}

impl From<Report> for Analysis {
    fn from(report: Report) -> Self {
        Self {
            report,
            recommendations: Vec::new(),
            sessions_by_agent: BTreeMap::new(),
            ranking: Default::default(),
            about: BTreeMap::new(),
        }
    }
}

/// One suggestion with its totals across agents. Every screen reads its counts
/// here. A session belongs to one agent, so the counts of the agents add up.
pub struct Finding<'a> {
    pub members: Vec<&'a Recommendation>,
    pub matches: u64,
    pub sessions: u64,
}

impl<'a> Finding<'a> {
    pub fn of(item: &'a Recommendation) -> Self {
        Self {
            matches: item.count,
            sessions: item.sessions.into(),
            members: vec![item],
        }
    }

    pub fn evidence(&self) -> impl Iterator<Item = &Evidence> {
        self.members.iter().flat_map(|item| &item.evidence)
    }

    /// Set when the evidence lists only some of the matched sessions. A report
    /// saved by an earlier run keeps the sessions with the most matches.
    pub fn sample(&self) -> Option<String> {
        let listed = self.evidence().count() as u64;
        debug_assert!(listed <= self.sessions);
        (listed > 0 && listed < self.sessions).then(|| {
            let matches = self.evidence().map(|row| row.count).sum();
            format!(
                "Sample: {} of {} sessions, {} of {} matches. Press r to rescan and list all.",
                format_count(listed),
                format_count(self.sessions),
                format_count(matches),
                format_count(self.matches),
            )
        })
    }
}

impl Analysis {
    /// Open recommendations that make the same suggestion for different agents.
    pub fn same_suggestion(&self, index: usize) -> Vec<usize> {
        let item = &self.recommendations[index];
        if !self.actionable(item) {
            return vec![index];
        }
        self.recommendations
            .iter()
            .enumerate()
            .filter(|(_, other)| self.actionable(other) && other.suggestion() == item.suggestion())
            .map(|(i, _)| i)
            .collect()
    }

    pub fn finding(&self, index: usize) -> Finding<'_> {
        let members: Vec<_> = self
            .same_suggestion(index)
            .into_iter()
            .map(|i| &self.recommendations[i])
            .collect();
        Finding {
            matches: members.iter().map(|item| item.count).sum(),
            sessions: members.iter().map(|item| u64::from(item.sessions)).sum(),
            members,
        }
    }

    /// Which tool, project or file the suggestion for `members` is about, how
    /// often, and one step. It is for the screen of this computer only.
    pub fn about_line(&self, members: &[&Recommendation]) -> Option<String> {
        crate::about::line(&self.about, members)
    }

    /// Adds the names next to each suggestion in the JSON of a local scan.
    pub fn add_about_json(&self, value: &mut serde_json::Value) {
        let Some(rows) = value["recommendations"].as_array_mut() else {
            return;
        };
        for (row, item) in rows.iter_mut().zip(&self.recommendations) {
            if let (Some(line), Some(about)) = (self.about_line(&[item]), self.about.get(&item.id))
            {
                row["about"] = serde_json::json!(about);
                row["about_line"] = line.into();
            }
        }
    }

    pub fn actionable(&self, item: &Recommendation) -> bool {
        item.state == State::Open && !self.ranking.applied.contains(&item.id)
    }

    pub fn summary_json(&self) -> serde_json::Value {
        let total = self.report.totals();
        let sessions: u64 = self
            .sessions_by_agent
            .values()
            .copied()
            .map(u64::from)
            .sum();
        let usage = self.report.usage();
        let unknown = self.report.coverage.unknown_tool_outcomes;
        let classified = total.tool_calls.saturating_sub(unknown);
        let skipped = self
            .report
            .coverage
            .bounded
            .as_ref()
            .map_or(0, |l| l.skipped_files);
        let oversized = self
            .report
            .coverage
            .bounded
            .as_ref()
            .map_or(0, |l| l.oversized_records);
        let partial = skipped > 0 || oversized > 0;
        serde_json::json!({
            "sessions": sessions,
            "tasks": total.tasks,
            "tool_calls": total.tool_calls,
            "failed_tool_calls": total.failed_tool_calls,
            "outcomes_classified": classified,
            "outcomes_unknown": unknown,
            "tokens": usage.tokens.map(|tokens| tokens.total()),
            "estimated_cost_usd": usage.cost_micros.map(|micros| micros as f64 / 1_000_000.0),
            "risky_commands": total.potentially_risky_actions,
            "pii_matches": total.potential_pii_outputs,
            "security_status": if total.potentially_risky_actions == 0 && total.potential_pii_outputs == 0 {
                "clean"
            } else {
                "findings"
            },
            "coverage_status": if partial { "partial" } else { "complete" },
            "skipped_files": skipped,
        })
    }

    pub fn open_suggestions(&self) -> usize {
        self.recommendations
            .iter()
            .filter(|item| self.actionable(item))
            .map(Recommendation::suggestion)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    pub fn plain_text(&self, scope: &Scope) -> String {
        let mut output = crate::findings::plain_text(&self.report);
        output.push_str("Recommendations · last 30 days\n");
        let open: Vec<_> = (0..self.recommendations.len())
            .filter(|&i| self.actionable(&self.recommendations[i]))
            .collect();
        if open.is_empty() {
            // A named problem above is advice too.
            output.push_str(if self.report.problems.is_empty() {
                "No open recommendations.\n"
            } else {
                "No other recommendations.\n"
            });
        }
        let mut listed = std::collections::BTreeSet::<usize>::new();
        for index in open {
            if listed.contains(&index) {
                continue;
            }
            // One entry for the agents that get the same advice.
            let item = &self.recommendations[index];
            let members: Vec<_> = self
                .same_suggestion(index)
                .into_iter()
                .filter(|&i| self.recommendations[i].action == item.action)
                .collect();
            listed.extend(&members);
            let members: Vec<_> = members.iter().map(|&i| &self.recommendations[i]).collect();
            let each = |count: fn(&Recommendation) -> u64| {
                let total = format_count(members.iter().map(|&item| count(item)).sum());
                if members.len() == 1 {
                    return total;
                }
                let parts: Vec<_> = members
                    .iter()
                    .map(|&item| format!("{} {}", item.agent, format_count(count(item))))
                    .collect();
                format!("{total} ({})", parts.join(", "))
            };
            let join = |text: fn(&Recommendation) -> &str| {
                let parts: Vec<_> = members.iter().map(|&item| text(item)).collect();
                parts.join(", ")
            };
            let about = self
                .about_line(&members)
                .map_or_else(String::new, |line| format!("  {line}\n"));
            output.push_str(&format!(
                "\n{} · {}  [{}]\n  Matches: {} · Sessions: {}\n{about}  {}\n",
                join(|item| &item.agent),
                item.title,
                join(|item| &item.id),
                each(|item| item.count),
                each(|item| item.sessions.into()),
                item.action
            ));
        }
        output.push('\n');
        output.push_str(&self.report.text(scope, self.report.most_failed_tool()));
        output
    }
}

/// Removes the suggestions that Gentrail doesn't make for now. A saved decision
/// about one stays in the local store. One that the person already applied stays,
/// so that it can still be tracked and rolled back.
pub fn withhold(analysis: &mut Analysis) {
    let applied = &analysis.ranking.applied;
    analysis
        .recommendations
        .retain(|item| !item.withheld() || applied.contains(&item.id));
}

#[derive(Default)]
pub(crate) struct Observations {
    items: BTreeMap<(Source, Pattern), Recommendation>,
    names: BTreeMap<(Source, Pattern), Counter>,
    tracked: BTreeMap<Source, BTreeMap<Pattern, crate::impact::FollowUp>>,
    sessions: BTreeMap<Source, u32>,
}

impl Observations {
    pub(crate) fn begin_tracking(
        &mut self,
        report: &Report,
        starts: &BTreeMap<String, DateTime<Utc>>,
    ) {
        if starts.is_empty() {
            return;
        }
        for (source, _) in report.sources() {
            for pattern in Pattern::ALL {
                let id = format!("{}-{}", source.identity().0, pattern.details().0);
                if let Some(&started) = starts
                    .get(&id)
                    .filter(|&&start| start < report.window_end_exclusive)
                {
                    self.tracked.entry(source).or_default().insert(
                        pattern,
                        crate::impact::FollowUp {
                            started,
                            sessions: 0,
                            matched_sessions: 0,
                            matches: 0,
                        },
                    );
                }
            }
        }
    }

    pub(crate) fn follow_up(&self) -> BTreeMap<String, crate::impact::FollowUp> {
        self.tracked
            .iter()
            .flat_map(|(source, patterns)| {
                patterns.iter().map(|(pattern, &counts)| {
                    (
                        format!("{}-{}", source.identity().0, pattern.details().0),
                        counts,
                    )
                })
            })
            .collect()
    }

    pub(crate) fn session(&mut self, source: Source, key: &str, report: &Report, events: &[Event]) {
        // Traversal supplies each scope-local session key once. Count sessions
        // without matches too, but exclude sessions outside the report window.
        let tracked = self.tracked.get(&source);
        let mut last = None;
        let mut post = BTreeMap::<Pattern, u64>::new();
        let mut matches = BTreeMap::<Pattern, (u64, DateTime<Utc>)>::new();
        for event in events {
            if event.timestamp < report.window_start
                || event.timestamp >= report.window_end_exclusive
            {
                continue;
            }
            last = Some(last.map_or(event.timestamp, |time: DateTime<Utc>| {
                time.max(event.timestamp)
            }));
            let mut record = |pattern, count| {
                if count == 0 {
                    return;
                }
                if tracked
                    .and_then(|patterns| patterns.get(&pattern))
                    .is_some_and(|row| event.timestamp >= row.started)
                {
                    *post.entry(pattern).or_default() += count;
                }
                let (sum, latest) = matches.entry(pattern).or_insert((0, event.timestamp));
                *sum += count;
                *latest = (*latest).max(event.timestamp);
            };
            for pattern in &event.patterns {
                record(*pattern, 1);
            }
            for subject in &event.subjects {
                if let Subject {
                    pattern: Some(pattern),
                    ..
                } = subject
                {
                    self.names
                        .entry((source, *pattern))
                        .or_default()
                        .add(subject);
                }
            }
            record(Pattern::MissingCommand, event.diagnostics.missing_commands);
        }
        let Some(last) = last else {
            return;
        };
        *self.sessions.entry(source).or_default() += 1;
        // A session spanning the change contributes only its later events, once.
        if let Some(patterns) = self.tracked.get_mut(&source) {
            for (pattern, row) in patterns {
                if last < row.started {
                    continue;
                }
                row.sessions += 1;
                if let Some(count) = post.get(pattern) {
                    row.matched_sessions += 1;
                    row.matches += count;
                }
                debug_assert!(row.matched_sessions <= row.sessions);
            }
        }
        for (pattern, (count, latest)) in matches {
            let (agent_id, agent) = source.identity();
            let (suffix, title, action) = pattern.details();
            let item = self
                .items
                .entry((source, pattern))
                .or_insert_with(|| Recommendation {
                    id: format!("{agent_id}-{suffix}"),
                    title: title.into(),
                    agent: agent.into(),
                    action: action.into(),
                    count: 0,
                    sessions: 0,
                    evidence: Vec::new(),
                    state: State::Open,
                });
            debug_assert!(item.reason().len() <= 64);
            // Traversal supplies each full session key once.
            item.count += count;
            item.sessions += 1;
            item.evidence.push(Evidence {
                session: key[..12].to_owned(),
                date: latest.format("%Y-%m-%d").to_string(),
                count,
            });
            debug_assert!(item.count >= u64::from(item.sessions));
            debug_assert_eq!(item.evidence.len(), item.sessions as usize);
        }
    }

    pub(crate) fn impact_samples(&self) -> Vec<crate::impact::Sample> {
        self.sessions
            .iter()
            .map(|(&source, &sessions)| crate::impact::Sample {
                source,
                complete: false,
                sessions,
                matched_sessions: Some(
                    self.items
                        .iter()
                        .filter(|((agent, _), _)| *agent == source)
                        .map(|(_, item)| (item.id.clone(), item.sessions))
                        .collect(),
                ),
                matches: self
                    .items
                    .iter()
                    .filter(|((agent, _), _)| *agent == source)
                    .map(|(_, item)| (item.id.clone(), item.count))
                    .collect(),
            })
            .collect()
    }

    pub(crate) fn about(&self) -> BTreeMap<String, About> {
        let none = Counter::default();
        self.items
            .iter()
            .filter(|(_, item)| item.sessions >= 2)
            .map(|(key, item)| {
                let names = self.names.get(key).unwrap_or(&none);
                (item.id.clone(), names.about(key.1, item.count))
            })
            .collect()
    }

    pub(crate) fn recommendations(self) -> Vec<Recommendation> {
        self.items
            .into_iter()
            .filter(|(_, item)| item.sessions >= 2)
            // Counts belong in the evidence. Changing an installed instruction's
            // title or body on each scan would make it look manually edited.
            .map(|(_, mut item)| {
                item.evidence.sort_by(|a, b| {
                    b.count
                        .cmp(&a.count)
                        .then(b.date.cmp(&a.date))
                        .then(a.session.cmp(&b.session))
                });
                debug_assert_eq!(
                    item.evidence.iter().map(|row| row.count).sum::<u64>(),
                    item.count
                );
                item
            })
            .collect()
    }
}
