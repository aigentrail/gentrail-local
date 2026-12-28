use crate::source::Source;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};

#[derive(Deserialize)]
struct SessionMetadata {
    #[serde(rename = "type")]
    kind: Option<String>,
    cwd: Option<String>,
    payload: Option<SessionPayload>,
}

#[derive(Deserialize)]
struct SessionPayload {
    cwd: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Observe,
    Enforce,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    User,
    Repo(PathBuf),
    Dir(PathBuf),
}

impl Scope {
    fn current_directory() -> Result<PathBuf, String> {
        std::env::current_dir()
            .and_then(|directory| directory.canonicalize())
            .map_err(|_| "cannot resolve scope directory".into())
    }

    pub fn tui_default() -> Result<Self, String> {
        let directory = Self::current_directory()?;
        Ok(Self::repository(&directory)?.unwrap_or(Self::Dir(directory)))
    }

    pub fn resolve(name: &str) -> Result<Self, String> {
        if name == "user" {
            return Ok(Self::User);
        }
        let directory = Self::current_directory()?;
        match name {
            "dir" => Ok(Self::Dir(directory)),
            "repo" => Self::repository(&directory)?
                .ok_or_else(|| "repo scope requires a Git worktree".into()),
            _ => Err("--scope must be repo, dir, or user".into()),
        }
    }

    fn repository(directory: &Path) -> Result<Option<Self>, String> {
        for ancestor in directory.ancestors() {
            match ancestor.join(".git").symlink_metadata() {
                Ok(metadata) if metadata.is_dir() || metadata.is_file() => {
                    return Ok(Some(Self::Repo(ancestor.to_owned())));
                }
                Ok(_) => return Err("repository marker must be a file or directory".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot inspect repository marker".into()),
            }
        }
        Ok(None)
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Repo(_) => "repo",
            Self::Dir(_) => "dir",
        }
    }

    // Session metadata is an attribution hint, never a path to open. Unknown
    // formats and ambiguous paths must not silently widen a restricted scope.
    pub fn includes_session(&self, raw: &[u8], source: Source) -> Result<Option<bool>, String> {
        if matches!(self, Self::User) {
            return Ok(Some(true));
        }
        let raw = std::str::from_utf8(raw).map_err(|_| "invalid session scope metadata")?;
        let value: SessionMetadata =
            serde_json::from_str(raw).map_err(|_| "invalid session scope metadata")?;
        let directory = match source {
            Source::Claude => value.cwd,
            Source::Codex
                if matches!(value.kind.as_deref(), Some("session_meta" | "turn_context")) =>
            {
                value.payload.and_then(|payload| payload.cwd)
            }
            Source::Pi | Source::Omp if value.kind.as_deref() == Some("session") => value.cwd,
            Source::Codex | Source::Pi | Source::Omp | Source::Agy => None,
        };
        self.admits_directory(directory.as_deref())
    }

    /// Check a pre-extracted session directory without re-parsing the record JSON.
    pub fn admits_directory(&self, directory: Option<&str>) -> Result<Option<bool>, String> {
        let root = match self {
            Self::User => return Ok(Some(true)),
            Self::Repo(root) | Self::Dir(root) => root,
        };
        let Some(directory) = directory else {
            return Ok(None);
        };
        let directory = Path::new(directory);
        if !directory.is_absolute()
            || directory.as_os_str().len() > 4096
            || directory
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return Err("session directory must be an unambiguous absolute path".into());
        }
        Ok(Some(directory.starts_with(root)))
    }
}

pub(crate) fn scope_key(scope: &Scope) -> String {
    let mut hash = Sha256::new();
    hash.update(b"gentrail-recommendations\0");
    hash.update(scope.name());
    if let Scope::Dir(path) | Scope::Repo(path) = scope {
        hash.update([0]);
        hash.update(path.as_os_str().as_encoded_bytes());
    }
    format!("{:x}", hash.finalize())
}
