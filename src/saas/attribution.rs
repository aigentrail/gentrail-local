//! Who made the model calls in a session file.
use super::{clean_session_ref, fast_jsonl::FastLine};
use crate::fix::Agent;
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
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
            };
        }
        let (Agent::Omp, [folders @ .., name]) = (agent, parts.as_slice()) else {
            return Self::default();
        };
        // omp writes <project>/<session>.jsonl for the session itself, then
        // <project>/<session>/**/<id>.jsonl for its subagents and advisors.
        let is_advisor = *name == "__advisor.jsonl"
            || (name.starts_with("__advisor.") && name.ends_with(".jsonl"));
        Self {
            is_subagent: !is_advisor && folders.len() > 1,
            is_advisor,
            parent: match folders {
                [project, session, ..] => {
                    session_id(&root.join(project).join(format!("{session}.jsonl")))
                }
                _ => None,
            },
        }
    }
}

/// The ID in a session file's header. A title record can come before it.
fn session_id(path: &Path) -> Option<String> {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    let head = BufReader::new(fs::File::open(path).ok()?.take(HEAD_BYTES_MAX));
    head.split(b'\n')
        .take(HEAD_LINES_MAX)
        .map_while(Result::ok)
        .find_map(|line| {
            let record: FastLine<'_> = serde_json::from_slice(&line).ok()?;
            (record.kind.as_deref() == Some("session"))
                .then(|| record.id.as_deref().and_then(clean_session_ref))
                .flatten()
        })
}
