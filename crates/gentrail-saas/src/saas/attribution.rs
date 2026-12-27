//! Who made the model calls in a session file, and for which project.
use super::{
    Connection, clean_session_ref,
    fast_jsonl::FastLine,
    otlp_proto::{KeyValue, kv_str},
    sanitize_arg_string,
};
use gentrail_core::agent::Agent;
use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    sync::OnceLock,
    time::Duration,
};

const HEAD_BYTES_MAX: u64 = 256 * 1024;
const HEAD_LINES_MAX: usize = 8;

/// What a file's place in the session folder says about its author.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Lineage {
    pub is_subagent: bool,
    pub is_advisor: bool,
    /// The session a person started, when this file belongs to one.
    pub parent: Option<String>,
    /// That session's folder. A subagent can work in a scratch copy.
    pub cwd: Option<String>,
}

impl Lineage {
    pub fn of(agent: Agent, root: &Path, path: &Path) -> Self {
        let Ok(rel) = path.strip_prefix(root) else {
            return Self::default();
        };
        let parts: Vec<_> = rel.iter().filter_map(|part| part.to_str()).collect();
        // <session>/subagents/<id>.jsonl
        if parts.contains(&"subagents") {
            return Self {
                is_subagent: true,
                is_advisor: false,
                parent: path
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::file_name)
                    .and_then(|name| name.to_str())
                    .and_then(clean_session_ref),
                cwd: None,
            };
        }
        let (Agent::Omp, [folders @ .., name]) = (agent, parts.as_slice()) else {
            return Self::default();
        };
        // omp writes <project>/<session>.jsonl for the session itself, then
        // <project>/<session>/**/<id>.jsonl for its subagents and advisors.
        let is_advisor = *name == "__advisor.jsonl"
            || (name.starts_with("__advisor.") && name.ends_with(".jsonl"));
        let head = match folders {
            [project, session, ..] => {
                session_head(&root.join(project).join(format!("{session}.jsonl")))
            }
            _ => None,
        };
        let (parent, cwd) = head.map_or((None, None), |(id, cwd)| (Some(id), cwd));
        Self {
            is_subagent: !is_advisor && folders.len() > 1,
            is_advisor,
            parent,
            cwd,
        }
    }
}

/// The ID and folder in a session header. A title record can come before it.
fn session_head(path: &Path) -> Option<(String, Option<String>)> {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    let head = BufReader::new(fs::File::open(path).ok()?.take(HEAD_BYTES_MAX));
    head.split(b'\n')
        .take(HEAD_LINES_MAX)
        .map_while(Result::ok)
        .find_map(|line| {
            let record: FastLine<'_> = serde_json::from_slice(&line).ok()?;
            if record.kind.as_deref() != Some("session") {
                return None;
            }
            let id = record.id.as_deref().and_then(clean_session_ref)?;
            Some((id, record.cwd.as_deref().map(str::to_owned)))
        })
}

/// Whether the organization lets this client send folder names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProjectNames {
    Sent,
    Hidden,
    /// The server has no such setting, so nothing may be sent.
    Unsupported,
}

impl ProjectNames {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Hidden => "hidden",
            Self::Unsupported => "unsupported",
        }
    }

    /// The server keeps the first copy of each usage record, so a name left
    /// out of this import can't be added by a later one. A setting that can't
    /// be read therefore stops the upload instead of counting as "off".
    pub fn fetch(conn: &Connection, retries: u32, base_ms: u64) -> Result<Self, String> {
        let http = super::http_agent();
        let mut attempt = 0;
        loop {
            let reply = http
                .get(&conn.controls_url())
                .header("Authorization", &format!("Bearer {}", conn.api_key))
                .call();
            if let Ok(mut reply) = reply {
                let status = reply.status().as_u16();
                let body = reply
                    .body_mut()
                    .with_config()
                    .limit(64 * 1024)
                    .read_to_vec();
                match (status, body) {
                    (200, Ok(body)) => return Ok(Self::parse(&body)),
                    (429 | 500.., _) | (200, Err(_)) => {}
                    _ => return Ok(Self::Unsupported),
                }
            }
            if attempt >= retries.min(3) {
                return Err(
                    "could not check whether your organization allows folder names, so nothing was uploaded"
                        .into(),
                );
            }
            std::thread::sleep(
                super::backoff_delay(base_ms, attempt, 0).min(Duration::from_secs(5)),
            );
            attempt += 1;
        }
    }

    fn parse(body: &[u8]) -> Self {
        let settings: Value = serde_json::from_slice(body).unwrap_or_default();
        if settings["session_project"] == "on" {
            Self::Sent
        } else if settings["controls"].is_object() {
            Self::Hidden
        } else {
            Self::Unsupported
        }
    }
}

/// The usage record attribute that names a session's project, or says why
/// there is no name. Only the folder's own name is ever sent, never its path.
pub(super) fn project_attr(
    names: ProjectNames,
    home: &Path,
    cwd: Option<&str>,
) -> Option<KeyValue> {
    static NAME: OnceLock<Option<regex::Regex>> = OnceLock::new();
    let state = |reason| Some(kv_str("gentrail.session.project_state", reason));
    match names {
        ProjectNames::Unsupported => return None,
        ProjectNames::Hidden => return state("hidden"),
        ProjectNames::Sent => {}
    }
    // The home folder is named after the person, and isn't a project.
    let folder = cwd
        .map(Path::new)
        .filter(|folder| *folder != home && home.canonicalize().ok().as_deref() != Some(*folder));
    let Some(name) = folder.and_then(Path::file_name) else {
        return state("none");
    };
    let plain = super::cached_regex(&NAME, r"^[\p{L}\p{N}][\p{L}\p{N}._ -]{0,63}$");
    match name.to_str() {
        Some(name)
            if plain.is_some_and(|re| re.is_match(name))
                && sanitize_arg_string(name, 64) == name =>
        {
            Some(kv_str("gentrail.session.project", name))
        }
        _ => state("withheld"),
    }
}
