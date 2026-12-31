//! Shared transcript file discovery, fingerprinting, and safe private-file opening
//! primitives used by both `scan` and `copies`.

use crate::report::Source;
use cap_std::fs::Dir;
use std::ffi::OsString;
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::sync::LazyLock;
use std::time::SystemTime;

const ANALYSIS_VERSION: &str = "analysis-v54";

/// What the stored results of a session depend on beside its file: how it is read,
/// and the prices behind its cost.
pub(crate) fn analysis_version() -> &'static str {
    static VERSION: LazyLock<String> = LazyLock::new(|| {
        let prices = crate::model_prices::version();
        format!("{ANALYSIS_VERSION}-{prices}")
    });
    &VERSION
}

/// How many folders below its session root an agent's file can be, in a scan and in
/// an import.
pub const DEPTH_MAX: u32 = 32;
pub(crate) const READ_FAILED: &str = "local scan transcript read failed";

pub(crate) const ROOTS: &[(&[&str], Source)] = &[
    (&[".claude", "projects"], Source::Claude),
    (&[".config", "claude", "projects"], Source::Claude),
    (
        &["Library", "Application Support", "Claude", "projects"],
        Source::Claude,
    ),
    (&[".codex", "sessions"], Source::Codex),
    (&[".codex", "archived_sessions"], Source::Codex),
    (&[".config", "codex", "sessions"], Source::Codex),
    (&[".config", "codex", "archived_sessions"], Source::Codex),
    (
        &["Library", "Application Support", "codex", "sessions"],
        Source::Codex,
    ),
    (&[".pi", "agent", "sessions"], Source::Pi),
    (&[".config", "pi", "sessions"], Source::Pi),
    (
        &["Library", "Application Support", "pi", "sessions"],
        Source::Pi,
    ),
    (&[".omp", "agent", "sessions"], Source::Omp),
    (&[".config", "omp", "sessions"], Source::Omp),
    (
        &["Library", "Application Support", "omp", "sessions"],
        Source::Omp,
    ),
    (
        &[".gemini", "antigravity-cli", "conversations"],
        Source::Agy,
    ),
    (&[".gemini", "antigravity", "conversations"], Source::Agy),
    (
        &[".gemini", "antigravity-ide", "conversations"],
        Source::Agy,
    ),
];

/// The session folders of an agent, below the home directory.
pub(crate) fn roots(source: Source) -> impl Iterator<Item = std::path::PathBuf> {
    ROOTS
        .iter()
        .filter(move |(_, agent)| *agent == source)
        .map(|(components, _)| components.iter().collect())
}

#[derive(Default)]
pub(crate) struct Budget {
    pub(crate) prior_files: u32,
    pub(crate) cancelled: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub(crate) entries: u32,
    pub(crate) bytes: u64,
}

impl Budget {
    pub(crate) fn check(&self) -> Result<(), String> {
        if self
            .cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        {
            return Err("Scan cancelled. No new session summaries saved.".into());
        }
        Ok(())
    }
}

pub(crate) fn fingerprint(
    directory: &Dir,
    name: &OsString,
    metadata: &cap_std::fs::Metadata,
    sqlite: bool,
) -> Result<String, String> {
    fn stamp(metadata: &cap_std::fs::Metadata) -> Result<String, String> {
        let modified = metadata
            .modified()
            .map_err(|_| "cannot inspect transcript modification time")?
            .into_std();
        let elapsed = modified
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| "invalid transcript modification time")?;
        Ok(format!(
            "{}:{}:{}",
            metadata.len(),
            elapsed.as_secs(),
            elapsed.subsec_nanos()
        ))
    }
    // Project metadata may follow an unattributed preamble.
    let mut result = format!("{}:{}", analysis_version(), stamp(metadata)?);
    if sqlite {
        for suffix in ["-wal", "-journal"] {
            let mut sidecar = name.clone();
            sidecar.push(suffix);
            match directory.symlink_metadata(&sidecar) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                    result.push_str(&format!(":{suffix}:{}", stamp(&metadata)?));
                }
                Ok(_) => return Err("conversation journal must be a regular file".into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => result.push_str(":absent"),
                Err(_) => return Err("cannot inspect conversation journal".into()),
            }
        }
    }
    Ok(result)
}

#[derive(Clone, Copy)]
pub(crate) enum TranscriptFormat {
    JsonLines,
    Compressed,
    Sqlite,
}

impl TranscriptFormat {
    /// The first `len` bytes of the file, as the agent wrote them.
    pub(crate) fn reader<'a>(
        self,
        file: &'a mut cap_std::fs::File,
        len: u64,
    ) -> Box<dyn Read + 'a> {
        let file = file.take(len);
        match self {
            Self::Compressed => Box::new(crate::compressed::Decoder::new(BufReader::new(file))),
            Self::JsonLines | Self::Sqlite => Box::new(file),
        }
    }

    pub(crate) fn is_damaged(self, error: &str) -> bool {
        matches!(self, Self::Compressed) && error == READ_FAILED
    }
}

pub(crate) fn transcript_format(name: &OsString, source: Source) -> Option<TranscriptFormat> {
    let compressed = name.to_str().and_then(crate::compressed::plain_name);
    if source == Source::Codex && compressed.is_some() {
        return Some(TranscriptFormat::Compressed);
    }
    match Path::new(name).extension()?.to_str()? {
        "jsonl" => Some(TranscriptFormat::JsonLines),
        "db" | "sqlite" | "sqlite3" if source == Source::Agy => Some(TranscriptFormat::Sqlite),
        _ => None,
    }
}

pub(crate) fn excluded_entry(name: &OsString) -> bool {
    let lowercase = name.to_string_lossy().to_ascii_lowercase();
    lowercase == ".env"
        || lowercase.starts_with(".env.")
        || matches!(
            lowercase.trim_start_matches('.').split('.').next(),
            Some(
                "auth"
                    | "credential"
                    | "credentials"
                    | "secret"
                    | "secrets"
                    | "token"
                    | "tokens"
                    | "config"
                    | "settings"
                    | "api_key"
                    | "apikey"
                    | "keys"
                    | "oauth"
            )
        )
}

pub(crate) fn open_transcript(directory: &Dir, name: &OsString) -> io::Result<cap_std::fs::File> {
    let mut options = crate::hook_files::private_options();
    options.read(true);
    directory.open_with(name, &options)
}
