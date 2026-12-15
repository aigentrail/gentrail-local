use crate::{network, report::Report};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Default)]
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
    preview_and_send(&payload, &options, console, network::post)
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
    let mut history = crate::history::History::open(home)?;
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

fn preview_and_send(
    payload: &[u8],
    options: &Options,
    console: &mut Console<'_>,
    send: impl FnOnce(&str, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    console
        .preview
        .write_all(payload)
        .and_then(|()| console.preview.flush())
        .map_err(|_| "cannot print exact payload preview. Nothing sent")?;
    if matches!(options.consent, Consent::DryRun) {
        writeln!(console.notice, "Dry run. Nothing sent.")
            .map_err(|_| "cannot write dry-run notice")?;
        return Ok(());
    }
    let Some(endpoint) = options.endpoint.as_deref() else {
        writeln!(
            console.notice,
            "Nothing sent. To upload, run connect with an explicit --endpoint HTTPS_URL."
        )
        .map_err(|_| "cannot write local-only notice")?;
        return Ok(());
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
            return Ok(());
        }
    }
    // Send these in-memory bytes, not a second scan or a reread of the file.
    send(endpoint, payload)?;
    writeln!(
        console.notice,
        "Summary uploaded once. No connection or automatic sync was installed."
    )
    .map_err(|_| "cannot write upload result")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn consent_gates_all_network_work_and_preserves_preview_bytes() -> Result<(), String> {
        let payload = b"{\"schema_version\":1,\"tasks\":12}\n";
        for (consent, answer, endpoint, expected_sends) in [
            (
                Consent::DryRun,
                "yes\n",
                Some("https://example.test/upload"),
                0,
            ),
            (
                Consent::Prompt,
                "no\n",
                Some("https://example.test/upload"),
                0,
            ),
            (Consent::Prompt, "", Some("https://example.test/upload"), 0),
            (
                Consent::Prompt,
                "maybe\n",
                Some("https://example.test/upload"),
                0,
            ),
            (
                Consent::Prompt,
                "yes\n",
                Some("https://example.test/upload"),
                1,
            ),
            (Consent::Yes, "", Some("https://example.test/upload"), 1),
            (Consent::Prompt, "yes\n", None, 0),
        ] {
            let mut preview = Vec::new();
            let mut notice = Vec::new();
            let mut sends = 0;
            preview_and_send(
                payload,
                &Options {
                    endpoint: endpoint.map(str::to_owned),
                    output: None,
                    consent,
                },
                &mut Console {
                    input: &mut Cursor::new(answer),
                    preview: &mut preview,
                    notice: &mut notice,
                },
                |destination, body| {
                    sends += 1;
                    assert_eq!(destination, "https://example.test/upload");
                    assert_eq!(body, payload);
                    Ok(())
                },
            )?;
            assert_eq!(sends, expected_sends);
            assert_eq!(preview, payload);
        }
        Ok(())
    }

    #[test]
    fn preview_failure_and_upload_failure_never_retry() -> Result<(), String> {
        let options = Options {
            endpoint: Some("https://example.test/upload".into()),
            consent: Consent::Yes,
            ..Options::default()
        };
        let mut notice = Vec::new();
        let failed = preview_and_send(
            b"{}\n",
            &options,
            &mut Console {
                input: &mut Cursor::new(""),
                preview: &mut std::io::Cursor::new(&mut [0_u8; 0][..]),
                notice: &mut notice,
            },
            |_, _| panic!("failed preview must not upload"),
        );
        assert!(failed.is_err());
        let mut sends = 0;
        assert!(
            preview_and_send(
                b"{}\n",
                &options,
                &mut Console {
                    input: &mut Cursor::new(""),
                    preview: &mut Vec::new(),
                    notice: &mut notice,
                },
                |_, _| {
                    sends += 1;
                    Err("synthetic receiver failure".into())
                }
            )
            .is_err()
        );
        assert_eq!(sends, 1);
        Ok(())
    }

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
