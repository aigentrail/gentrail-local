//! What a person sees while an import runs. The time left is shown only when
//! it was measured, never guessed.
use super::HistoryCoverage;
use serde::Serialize;
use std::collections::VecDeque;

/// Without an answer for this long, the import counts as waiting.
pub(super) const SILENT_MS: u64 = 10_000;

/// Live progress snapshot emitted during bulk history upload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ImportProgress {
    pub batches_completed: usize,
    pub batches_total: usize,
    pub spans_submitted: usize,
    pub spans_accepted: usize,
    pub spans_rejected: usize,
    /// Submitted spans for which the collector supplied no persistence receipt.
    pub spans_unverified: usize,
    /// Present as a pair only when every batch has an exact write breakdown.
    pub spans_created: Option<usize>,
    pub spans_replayed: Option<usize>,
    pub spans_total: usize,
    pub sessions_completed: usize,
    pub sessions_resumed: usize,
    pub sessions_total: usize,
    /// `found` is known before the first file is read, and the outcomes add up
    /// to it at the end. A file counts as imported once the server answered for
    /// all of its spans.
    pub files: HistoryCoverage,
    pub retries: usize,
    pub throttled: bool,
    /// Time until the next request when the server asked to slow down.
    pub pause_ms: u64,
    /// Time that the oldest open request has gone without an answer.
    pub silent_ms: u64,
    /// None while the speed or the remaining work isn't known well enough.
    pub left_ms: Option<u64>,
    pub elapsed_ms: u64,
}

impl ImportProgress {
    /// One line per topic, for a terminal, a log or the terminal UI.
    pub fn lines(&self, label: &str) -> Vec<String> {
        if self.files.found == 0 {
            return vec![format!("Importing {label}: looking for history files")];
        }
        let waiting = if self.pause_ms > 0 {
            Some(format!(
                "Waiting: the server asked to slow down, next try in {} s",
                self.pause_ms.div_ceil(1000)
            ))
        } else if self.silent_ms >= SILENT_MS {
            Some(format!(
                "Waiting: no confirmation from the server for {} s",
                self.silent_ms / 1000
            ))
        } else {
            None
        };
        let mut head = format!(
            "Importing {label}: {} of {} files done",
            self.files.done(),
            self.files.found
        );
        // Half that silence already makes the measured speed doubtful.
        let answering = waiting.is_none() && self.silent_ms < SILENT_MS / 2;
        if let Some(ms) = self.left_ms.filter(|_| answering) {
            head.push_str(&format!(", {} left", duration(ms)));
        }
        let mut lines = vec![head];
        let files = self.files.outcomes();
        if !files.is_empty() {
            lines.push(format!("Files: {files}"));
        }
        if self.spans_submitted > 0 {
            let mut spans = format!("Spans: {} accepted", self.spans_accepted);
            if let (Some(created), Some(replayed)) = (self.spans_created, self.spans_replayed) {
                spans.push_str(&format!(" ({created} new, {replayed} already stored)"));
            }
            let retries = if self.retries == 1 {
                "retry"
            } else {
                "retries"
            };
            for (count, label) in [
                (self.spans_rejected, "rejected"),
                (self.spans_unverified, "unverified"),
                (self.retries, retries),
            ] {
                if count > 0 {
                    spans.push_str(&format!(", {count} {label}"));
                }
            }
            lines.push(spans);
        }
        lines.extend(waiting);
        lines
    }

    /// The same lines, indented under the first one and wrapped to `width`.
    pub fn block(&self, label: &str, width: usize) -> Vec<String> {
        let mut block = Vec::new();
        for (index, line) in self.lines(label).into_iter().enumerate() {
            let (mut indent, mut text) = (if index == 0 { "" } else { "  " }, line.as_str());
            while let Some((end, _)) = text.char_indices().nth(width - indent.len()) {
                // Keep a count with its label where possible.
                let Some(cut) = text[..end]
                    .rfind(", ")
                    .map(|comma| comma + 1)
                    .or_else(|| text[..=end].rfind(' '))
                else {
                    break;
                };
                block.push(format!("{indent}{}", &text[..cut]));
                (indent, text) = ("    ", &text[cut + 1..]);
            }
            block.push(format!("{indent}{text}"));
        }
        block
    }
}

/// Coarse on purpose: the estimate isn't exact to the second.
fn duration(ms: u64) -> String {
    let secs = ms.div_ceil(1000);
    match secs {
        0..=10 => "less than 10 s".to_owned(),
        11..=90 => format!("about {} s", secs.div_ceil(10) * 10),
        91..=5400 => format!("about {} min", secs.div_ceil(60)),
        _ => {
            let tens = secs.div_ceil(600);
            format!("about {} h {} min", tens / 6, tens % 6 * 10)
        }
    }
}

/// Upload speed since the last wait, and over the last few seconds.
#[derive(Default)]
pub(super) struct Speed {
    first: Option<(u64, usize)>,
    recent: VecDeque<(u64, usize)>,
}

impl Speed {
    const SAMPLE_MS: u64 = 500;
    const RECENT_MS: u64 = 20_000;
    /// Shorter measurements say more about startup than about the import.
    const MEASURED_MS: u64 = 10_000;

    pub(super) fn record(&mut self, at_ms: u64, sent: usize) {
        if sent == 0
            || self
                .recent
                .back()
                .is_some_and(|(last, _)| at_ms < last + Self::SAMPLE_MS)
        {
            return;
        }
        self.first.get_or_insert((at_ms, sent));
        self.recent.push_back((at_ms, sent));
        while self
            .recent
            .get(1)
            .is_some_and(|(at, _)| at + Self::RECENT_MS <= at_ms)
        {
            self.recent.pop_front();
        }
    }

    /// Time to send `left` more spans. None before 10 seconds of uploads and
    /// 5% of the work, and while the speed is changing a lot.
    pub(super) fn time_left_ms(&self, left: f64) -> Option<u64> {
        let &(now, sent) = self.recent.back()?;
        let per_ms = |from: (u64, usize)| {
            let ms = now
                .checked_sub(from.0)
                .filter(|&ms| ms >= Self::MEASURED_MS)?;
            Some((sent - from.1) as f64 / ms as f64)
        };
        let (overall, recent) = (per_ms(self.first?)?, per_ms(*self.recent.front()?)?);
        let steady = recent > 0.0 && (0.5..=2.0).contains(&(recent / overall));
        (steady && sent as f64 >= 0.05 * (sent as f64 + left)).then(|| (left / recent) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress() -> ImportProgress {
        ImportProgress {
            spans_submitted: 38_402,
            spans_accepted: 38_400,
            spans_rejected: 2,
            spans_created: Some(26_400),
            spans_replayed: Some(12_000),
            files: HistoryCoverage {
                found: 5000,
                imported: 900,
                already_imported: 300,
                excluded: 36,
                unsupported: 3,
                failed: 1,
                ..HistoryCoverage::default()
            },
            left_ms: Some(170_000),
            ..ImportProgress::default()
        }
    }

    // Regression: a running import hid the file total, the skipped and failed
    // files and the reason for a wait, and its line wrapped at 80 columns.
    #[test]
    fn a_running_import_accounts_for_files_spans_and_waits() {
        let block = |p: ImportProgress| p.block("omp", 79).join("\n");
        insta::assert_snapshot!(block(progress()), @r"
        Importing omp: 1240 of 5000 files done, about 3 min left
          Files: 900 imported, 300 already imported, 36 excluded, 3 unsupported,
            1 failed
          Spans: 38400 accepted (26400 new, 12000 already stored), 2 rejected
        ");
        // The time left would be a guess while the server isn't answering.
        let paused = ImportProgress {
            pause_ms: 11_200,
            retries: 6,
            ..progress()
        };
        insta::assert_snapshot!(block(paused), @r"
        Importing omp: 1240 of 5000 files done
          Files: 900 imported, 300 already imported, 36 excluded, 3 unsupported,
            1 failed
          Spans: 38400 accepted (26400 new, 12000 already stored), 2 rejected,
            6 retries
          Waiting: the server asked to slow down, next try in 12 s
        ");
        let silent = ImportProgress {
            silent_ms: 14_900,
            ..progress()
        };
        assert!(block(silent).ends_with("Waiting: no confirmation from the server for 14 s"));
        assert!(!block(silent).contains("left"));
        let stalling = block(ImportProgress {
            silent_ms: 5_000,
            ..progress()
        });
        assert!(!stalling.contains("left") && !stalling.contains("Waiting"));
        insta::assert_snapshot!(block(ImportProgress::default()), @"Importing omp: looking for history files");
    }

    #[hegel::test]
    fn every_line_fits_the_terminal(tc: hegel::TestCase) {
        let number = || tc.draw(hegel::generators::integers::<usize>().max_value(9_999_999));
        let p = ImportProgress {
            spans_submitted: number() + 1,
            spans_accepted: number(),
            spans_rejected: number(),
            spans_created: Some(number()),
            spans_replayed: Some(number()),
            files: HistoryCoverage {
                found: number() + 1,
                imported: number(),
                already_imported: number(),
                excluded: number(),
                unsupported: number(),
                failed: number(),
                ..HistoryCoverage::default()
            },
            pause_ms: number() as u64,
            ..ImportProgress::default()
        };
        for width in [40, 60, 79] {
            let block = p.block("claude", width);
            assert!(block.iter().all(|line| line.chars().count() <= width));
            let words = |text: String| {
                text.split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            };
            assert_eq!(words(block.join(" ")), words(p.lines("claude").join(" ")));
        }
    }

    // Exhaustive: the four cases that decide if a time can be shown.
    #[test]
    fn the_time_left_needs_enough_steady_uploads() {
        let upload = |rates: &[(u64, usize)]| {
            let (mut speed, mut at, mut sent) = (Speed::default(), 0, 1);
            for &(seconds, per_second) in rates {
                for _ in 0..seconds {
                    speed.record(at, sent);
                    at += 1000;
                    sent += per_second;
                }
            }
            speed
        };
        let steady = upload(&[(31, 100)]);
        assert_eq!(steady.time_left_ms(6000.0), Some(60_000));
        assert_eq!(upload(&[(9, 100)]).time_left_ms(6000.0), None, "too early");
        assert_eq!(steady.time_left_ms(1e6), None, "too little is done");
        assert_eq!(
            upload(&[(60, 100), (15, 0)]).time_left_ms(6000.0),
            None,
            "the upload is stalling"
        );
    }
}
