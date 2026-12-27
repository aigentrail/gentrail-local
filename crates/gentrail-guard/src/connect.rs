use crate::network;
use gentrail_core::report::Report;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default)]
pub enum Consent {
    #[default]
    Prompt,
    Yes,
    DryRun,
}

#[derive(Default)]
pub struct Options {
    pub endpoint: Option<String>,
    pub output: Option<PathBuf>,
    pub consent: Consent,
}

pub struct Console<'a> {
    pub input: &'a mut dyn BufRead,
    pub preview: &'a mut dyn Write,
    pub notice: &'a mut dyn Write,
}

pub fn run(report: &Report, options: Options, console: &mut Console<'_>) -> Result<(), String> {
    // Report's schema contains only counters and timestamps, never transcript
    // strings, identifiers, paths, event text or local configuration.
    let mut payload =
        serde_json::to_vec_pretty(report).map_err(|_| "cannot encode scan summary")?;
    payload.push(b'\n');
    let saved = save_summary(&payload, options.output.as_deref())?;
    writeln!(console.notice, "Local summary: {}", saved.display())
        .map_err(|_| "cannot write summary location")?;
    if let Some(upload) = preview(&payload, &options, console)? {
        post(upload)?;
        writeln!(
            console.notice,
            "Summary uploaded once. No connection or automatic sync was installed."
        )
        .map_err(|_| "cannot write upload result")?;
    }
    Ok(())
}

/// Explicit local handoff only. Existing consented aggregate uploads are separate.
pub fn export_history(
    home: &Path,
    target: &str,
    options: Options,
    console: &mut Console<'_>,
) -> Result<(), String> {
    if options.endpoint.is_some() || matches!(options.consent, Consent::Yes) {
        return Err(
            "history export is local-only. No endpoint or upload consent is accepted".into(),
        );
    }
    let mut history = gentrail_core::history::History::open(home)?;
    let batch = history.pending(target)?;
    let mut payload =
        serde_json::to_vec_pretty(&batch).map_err(|_| "cannot encode local history batch")?;
    payload.push(b'\n');
    let saved = save_summary(&payload, options.output.as_deref())?;
    console
        .preview
        .write_all(&payload)
        .and_then(|()| console.preview.flush())
        .map_err(|_| "cannot preview local history batch. Cursor unchanged")?;
    if !matches!(options.consent, Consent::DryRun) {
        history.acknowledge(target, &batch)?;
    }
    writeln!(
        console.notice,
        "Local history batch: {}. Nothing sent.{}",
        saved.display(),
        if matches!(options.consent, Consent::DryRun) {
            " Dry run. Cursor unchanged."
        } else {
            " Export cursor advanced after saving."
        }
    )
    .map_err(|_| "cannot write history export notice")?;
    Ok(())
}

fn save_summary(payload: &[u8], output: Option<&Path>) -> Result<PathBuf, String> {
    let directory = match output {
        Some(path) => path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty()),
        None => None,
    }
    .unwrap_or_else(|| Path::new("."));
    // tempfile creates private, exclusive regular files, including on Unix
    // where it uses mode 0600. Never overwrite an existing file or symlink.
    let mut file = tempfile::Builder::new()
        .prefix("gentrail-summary-")
        .suffix(".json")
        .tempfile_in(directory)
        .map_err(|_| "cannot create private local summary")?;
    file.write_all(payload)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| "cannot save local summary")?;
    match output {
        Some(path) => {
            file.persist_noclobber(path).map_err(
                |_| "summary output exists or cannot be saved. Choose a new --output path",
            )?;
            Ok(path.to_path_buf())
        }
        None => file
            .keep()
            .map(|(_, path)| path)
            .map_err(|_| "cannot retain local summary".into()),
    }
}

/// Only a successful preview and consent can produce this single-use request.
struct ApprovedUpload<'a> {
    endpoint: &'a str,
    payload: &'a [u8],
}

impl<'a> ApprovedUpload<'a> {
    fn into_parts(self) -> (&'a str, &'a [u8]) {
        (self.endpoint, self.payload)
    }
}

// A fresh agent has no stale pooled connection to replay. Mutation redirects
// are disabled, and neither credentials nor response bodies are retained.
fn post(upload: ApprovedUpload<'_>) -> Result<(), String> {
    let (endpoint, payload) = upload.into_parts();
    let response = network::client(0)
        .post(endpoint)
        .header("Content-Type", "application/json")
        .send(payload)
        .map_err(|_| "summary upload failed. No automatic retry was performed")?;
    if !response.status().is_success() {
        return Err("summary receiver refused the request. Nothing was retried".into());
    }
    Ok(())
}

fn preview<'a>(
    payload: &'a [u8],
    options: &'a Options,
    console: &mut Console<'_>,
) -> Result<Option<ApprovedUpload<'a>>, String> {
    console
        .preview
        .write_all(payload)
        .and_then(|()| console.preview.flush())
        .map_err(|_| "cannot print exact payload preview. Nothing sent")?;
    if matches!(options.consent, Consent::DryRun) {
        writeln!(console.notice, "Dry run. Nothing sent.")
            .map_err(|_| "cannot write dry-run notice")?;
        return Ok(None);
    }
    let Some(endpoint) = options.endpoint.as_deref() else {
        writeln!(
            console.notice,
            "Nothing sent. To upload, run connect with an explicit --endpoint HTTPS_URL."
        )
        .map_err(|_| "cannot write local-only notice")?;
        return Ok(None);
    };
    network::validate_endpoint(endpoint)?;
    writeln!(console.notice, "Destination: {endpoint}\nThe JSON preview above is the entire request body. No transcript text or identifiers are included.")
        .map_err(|_| "cannot write upload notice")?;
    if matches!(options.consent, Consent::Prompt) {
        write!(console.notice, "Upload this exact summary once? [y/N] ")
            .and_then(|()| console.notice.flush())
            .map_err(|_| "cannot write confirmation")?;
        let mut answer = String::new();
        (&mut *console.input)
            .take(16)
            .read_line(&mut answer)
            .map_err(|_| "cannot read confirmation. Nothing sent")?;
        if answer.len() >= 16 || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        {
            writeln!(console.notice, "Declined. Nothing sent.")
                .map_err(|_| "cannot write declined notice")?;
            return Ok(None);
        }
    }
    Ok(Some(ApprovedUpload { endpoint, payload }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[hegel::test]
    #[allow(clippy::unwrap_used)]
    fn only_the_complete_consented_preview_can_leave(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let payload = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(256));
        let mut output = vec![0; payload.len() - usize::from(tc.draw(gs::booleans()))];
        let answer = if tc.draw(gs::booleans()) {
            tc.draw(gs::sampled_from(vec![
                " YES ",
                "Y\n",
                "no\nyes",
                "yes             ",
            ]))
            .to_owned()
        } else {
            tc.draw(gs::text().max_size(24))
        };
        let consent = tc.draw(gs::sampled_from(vec![
            Consent::Yes,
            Consent::DryRun,
            Consent::Prompt,
        ]));
        let options = Options {
            endpoint: tc
                .draw(gs::booleans())
                .then(|| "https://example.test/upload".into()),
            consent,
            output: None,
        };
        let result = preview(
            &payload,
            &options,
            &mut Console {
                input: &mut Cursor::new(&answer),
                preview: &mut Cursor::new(output.as_mut_slice()),
                notice: &mut Vec::new(),
            },
        );
        if output.len() != payload.len() {
            assert!(result.is_err());
            return;
        }
        assert_eq!(output, payload);
        let response = answer.split_inclusive('\n').next().unwrap_or_default();
        // A bounded read can stop inside a UTF-8 character. It must not authorize a send.
        if matches!(consent, Consent::Prompt) && options.endpoint.is_some() && response.len() >= 16
        {
            assert!(matches!(result, Ok(None) | Err(_)));
            return;
        }
        let accepted = ["y", "yes"]
            .iter()
            .any(|word| response.trim().eq_ignore_ascii_case(word));
        let authorized = options.endpoint.is_some()
            && match consent {
                Consent::Yes => true,
                Consent::DryRun => false,
                Consent::Prompt => accepted,
            };
        let upload = result.unwrap();
        assert_eq!(upload.is_some(), authorized);
        if let Some(upload) = upload {
            assert_eq!(
                upload.into_parts(),
                ("https://example.test/upload", output.as_slice())
            );
        }
    }

    // Integration: Check permissions and exclusive creation on disk.
    #[test]
    fn summary_files_are_private_and_never_clobber() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let target = directory.path().join("summary.json");
        let bytes = b"{\"tasks\":1}\n";
        assert_eq!(save_summary(bytes, Some(&target))?, target);
        assert_eq!(std::fs::read(&target)?, bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&target)?.permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(save_summary(b"replacement", Some(&target)).is_err());
        assert_eq!(std::fs::read(&target)?, bytes);
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }
}
