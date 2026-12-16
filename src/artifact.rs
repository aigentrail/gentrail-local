//! Local, explicitly reviewed recommendation artifacts. No agent or transcript IO.
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::analysis::Recommendation;
use crate::scope::Scope;

const FILE_BYTES_MAX: usize = 1 << 20;
const BODY_BYTES_MAX: usize = 64 * 1024;

pub(crate) struct Preview {
    pub(crate) target: String,
    pub(crate) content: String,
    pub(crate) revision: Option<String>,
    pub(crate) installed: bool,
    path: PathBuf,
    before: Option<Vec<u8>>,
    after: Vec<u8>,
    pub(crate) owned: bool,
}

pub(crate) fn preview(
    home: &Path,
    scope: &Scope,
    item: &Recommendation,
) -> Result<Preview, String> {
    let root = match scope {
        Scope::User => home,
        Scope::Repo(root) | Scope::Dir(root) => root,
    };
    validate_path(root)?;
    let body = item.action.trim_end_matches('\n');
    if body.trim().is_empty()
        || body.len() > BODY_BYTES_MAX
        || item.title.trim().is_empty()
        || item.title.len() > 256
        || item.title.chars().any(char::is_control)
        || item.id.is_empty()
        || item.id.len() > 128
        || !item
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || body.contains("gentrail-artifact:")
        || body
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err("invalid or oversized recommendation artifact".into());
    }
    let user = matches!(scope, Scope::User);
    // Native agent locations only. Alternate homes never inherit real settings.
    let (instruction, skills) = match item.agent.as_str() {
        "Claude Code" if user => (".claude/CLAUDE.md", ".claude/skills"),
        "Claude Code" => ("CLAUDE.md", ".claude/skills"),
        "Codex" if user => (".codex/AGENTS.md", ".agents/skills"),
        "Codex" => ("AGENTS.md", ".agents/skills"),
        "pi" if user => (".pi/agent/AGENTS.md", ".pi/agent/skills"),
        "pi" => ("AGENTS.md", ".pi/skills"),
        _ => return Err("No supported instruction or skill file".into()),
    };
    let skill = item.skill();
    let real_home = std::env::var_os("HOME").is_some_and(|value| Path::new(&value) == home);
    let agent_directory = if user && real_home {
        let variable = match item.agent.as_str() {
            "Claude Code" => "CLAUDE_CONFIG_DIR",
            "Codex" => "CODEX_HOME",
            "pi" => "PI_CODING_AGENT_DIR",
            _ => return Err("unsupported agent".into()),
        };
        std::env::var_os(variable).map(PathBuf::from)
    } else {
        None
    };
    let path = if let Some(slug) = skill {
        validate_slug(slug)?;
        // Codex's user skill search path is HOME/.agents, not CODEX_HOME.
        let directory = if item.agent == "Codex" {
            root.join(skills)
        } else {
            agent_directory
                .as_ref()
                .map(|directory| directory.join("skills"))
                .unwrap_or_else(|| root.join(skills))
        };
        directory.join(slug).join("SKILL.md")
    } else {
        agent_directory
            .map(|directory| {
                directory.join(if item.agent == "Claude Code" {
                    "CLAUDE.md"
                } else {
                    "AGENTS.md"
                })
            })
            .unwrap_or_else(|| root.join(instruction))
    };
    validate_path(&path)?;
    let current = read(&path).map_err(|_| {
        format!(
            "Cannot update {} directly. Save a draft to edit it manually.",
            path.display()
        )
    })?;
    assemble(path, current, item, None)
}

// Only the body is revisable. The key, target, heading and skill metadata stay local.
pub(crate) fn valid_revision(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 4096 && !text.contains("gentrail-artifact:")
        && !text.contains("<!--") && !text.contains("-->")
        && !text.chars().any(|c| (c.is_control() && c!='\n') || matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
}

fn assemble(
    path: PathBuf,
    current: Option<Vec<u8>>,
    item: &Recommendation,
    proposal: Option<&str>,
) -> Result<Preview, String> {
    let key = format!(
        "{:x}",
        Sha256::digest(format!("{}\n{}", item.agent, item.id))
    );
    let mut marker = format!("<!-- gentrail-artifact:{key}:");
    let skill = item.skill();
    let text = current
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| "artifact target must be UTF-8")?
        .unwrap_or_default();
    // Reconstruct an approved revision on reopen. The exact block comparison below
    // checks the body digest as well as the original ownership and undo metadata.
    if text.matches(&marker).count() > 1 {
        return Err("instruction ownership marker is duplicated".into());
    }
    let stored = text
        .split_once(&marker)
        .and_then(|(_, rest)| rest.strip_prefix("revision:"));
    let revision = if let Some(stored) = stored {
        let error = "Revised guidance was edited. Review it manually.";
        let (_, block) = stored.split_once(" -->\n").ok_or(error)?;
        let (content, _) = block
            .split_once(&format!("\n<!-- /gentrail-artifact:{key} -->"))
            .ok_or(error)?;
        Some(if skill.is_some() {
            content
        } else {
            content
                .strip_prefix(&format!("## {}\n\n", item.title.trim()))
                .ok_or(error)?
        })
    } else {
        proposal
    };
    if let Some(revision) = revision {
        if !valid_revision(revision) {
            return Err("Invalid or oversized guidance revision.".into());
        }
        marker.push_str(&format!("revision:{:x}:", Sha256::digest(revision)));
        if stored.is_some() && !text.contains(&marker) {
            return Err("Revised guidance was edited. Review it manually.".into());
        }
    }
    let revision = revision.map(str::to_owned);
    let body = revision
        .as_deref()
        .unwrap_or_else(|| item.action.trim_end_matches('\n'));
    let (content, before, after, owned, installed) = if let Some(slug) = skill {
        // JSON quoting is also valid YAML scalar quoting for descriptive titles.
        let description = serde_json::to_string(item.title.trim())
            .map_err(|_| "cannot encode skill description")?;
        let content = format!(
            "---\nname: {slug}\ndescription: {description}\n---\n\n{marker}skill -->\n{body}\n<!-- /gentrail-artifact:{key} -->\n"
        );
        if current
            .as_ref()
            .is_some_and(|bytes| bytes != content.as_bytes())
        {
            return Err(format!(
                "A different skill already exists at {}.",
                path.display()
            ));
        }
        let installed = current.is_some();
        (content.clone(), None, content.into_bytes(), true, installed)
    } else {
        let block = |mode: &str| {
            format!(
                "\n\n{marker}{mode} -->\n## {}\n\n{body}\n<!-- /gentrail-artifact:{key} -->\n",
                item.title.trim()
            )
        };
        let created = block("created");
        let appended = block("appended");
        if text.contains(&marker) {
            let (content, created_file) = if text.contains(&created) {
                (created, true)
            } else if text.contains(&appended) {
                (appended, false)
            } else {
                return Err("owned instruction was edited. Review it manually".into());
            };
            let start = text.find(&content).ok_or("owned instruction is missing")?;
            let mut before = text[..start].to_owned();
            before.push_str(&text[start + content.len()..]);
            let before = if created_file && before.is_empty() {
                None
            } else {
                Some(before.into_bytes())
            };
            (content, before, text.as_bytes().to_vec(), true, true)
        } else if text.match_indices(body).any(|(start, _)| {
            let end = start + body.len();
            (start == 0 || text.as_bytes()[start - 1] == b'\n')
                && (end == text.len() || text.as_bytes()[end] == b'\n')
        }) {
            // Existing unowned instructions are not adopted merely by matching.
            (
                body.to_owned(),
                current.clone(),
                text.as_bytes().to_vec(),
                false,
                true,
            )
        } else {
            let content = if current.is_none() { created } else { appended };
            let mut after = text.as_bytes().to_vec();
            after.extend_from_slice(content.as_bytes());
            (content, current, after, true, false)
        }
    };
    if after.len() > FILE_BYTES_MAX {
        return Err("updated artifact exceeds one MiB".into());
    }
    Ok(Preview {
        target: path.to_string_lossy().into_owned(),
        content,
        revision,
        installed,
        path,
        before,
        after,
        owned,
    })
}

impl Preview {
    pub(crate) fn revise(&self, item: &Recommendation, body: &str) -> Result<Self, String> {
        if self.installed {
            return Err("Cannot revise installed guidance.".into());
        }
        let revised = assemble(self.path.clone(), self.before.clone(), item, Some(body))?;
        if revised.installed {
            return Err("That guidance is already present.".into());
        }
        Ok(revised)
    }

    pub(crate) fn apply(&self) -> Result<(), String> {
        self.change(false)
    }

    pub(crate) fn undo(&self) -> Result<(), String> {
        if !self.owned {
            return Err("matching instructions are not owned by Gentrail".into());
        }
        self.change(true)
    }

    #[cfg(unix)]
    fn change(&self, undo: bool) -> Result<(), String> {
        let after = Some(self.after.clone());
        let (expected, desired) = if undo {
            (&after, &self.before)
        } else {
            (&self.before, &after)
        };
        let Some(target) = crate::hook_files::Target::open(&self.path, !undo, true)? else {
            return if desired.is_none() {
                Ok(())
            } else {
                Err("artifact directory disappeared".into())
            };
        };
        if &target.read()? == desired {
            return Ok(());
        }
        target.replace(expected, desired)
    }

    #[cfg(not(unix))]
    fn change(&self, _undo: bool) -> Result<(), String> {
        Err("local artifact changes currently require Unix".into())
    }
}

/// A draft is independent of the agent's installation, including managed or linked files.
#[cfg(unix)]
pub(crate) fn draft(home: &Path, item: &Recommendation) -> Result<String, String> {
    validate_slug(&item.id)?;
    let path = home
        .join(".gentrail/drafts")
        .join(format!("{}.md", item.id));
    validate_path(&path)?;
    let content = if let Some(slug) = item.skill() {
        let description =
            serde_json::to_string(&item.title).map_err(|_| "Cannot encode skill description.")?;
        format!(
            "---\nname: {slug}\ndescription: {description}\n---\n\n{}\n",
            item.action
        )
    } else {
        format!("## {}\n\n{}\n", item.title, item.action)
    };
    let target = crate::hook_files::Target::open(&path, true, true)?
        .ok_or("Cannot create draft directory.")?;
    match target.read()? {
        None => target.replace(&None, &Some(content.into_bytes()))?,
        Some(bytes) if bytes == content.as_bytes() => (),
        Some(_) => return Err("Draft already exists. Move it before saving a new one.".into()),
    }
    Ok(path.display().to_string())
}

#[cfg(not(unix))]
pub(crate) fn draft(_home: &Path, _item: &Recommendation) -> Result<String, String> {
    Err("Saving drafts requires Unix.".into())
}

fn validate_path(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path.as_os_str().len() > 4096
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
        || path
            .to_str()
            .is_none_or(|text| text.chars().any(char::is_control))
    {
        return Err("artifact paths must be unambiguous absolute UTF-8 paths".into());
    }
    Ok(())
}

fn validate_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty()
        || slug.len() > 64
        || slug.starts_with('-')
        || slug.ends_with('-')
        || !slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(
            "skill slug must contain lowercase letters, digits and internal hyphens".into(),
        );
    }
    Ok(())
}

#[cfg(unix)]
fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    crate::hook_files::Target::open(path, false, false)?
        .map(|target| target.read())
        .transpose()
        .map(Option::flatten)
}

#[cfg(not(unix))]
fn read(_path: &Path) -> Result<Option<Vec<u8>>, String> {
    Err("local artifact review currently requires Unix".into())
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod properties {
    use super::*;
    use crate::analysis::State;
    use hegel::{TestCase, generators as gs};
    use std::fs;

    #[hegel::test]
    fn reviewed_changes_round_trip_without_clobbering_other_writes(tc: TestCase) {
        let home = crate::test_home().unwrap();
        let root = home.path();
        let scope = tc.draw(gs::sampled_from(vec![
            Scope::User,
            Scope::Dir(root.into()),
            Scope::Repo(root.into()),
        ]));
        let skill = tc.draw(gs::booleans());
        let item = Recommendation {
            id: if skill {
                "pi-workflow-edit-test"
            } else {
                "pi-corrections-scope"
            }
            .into(),
            agent: tc
                .draw(gs::sampled_from(vec!["Claude Code", "Codex", "pi"]))
                .into(),
            title: "Follow project conventions".into(),
            action: format!("Apply convention {}.", tc.draw(gs::integers::<u32>())),
            count: 2,
            sessions: 2,
            evidence: Vec::new(),
            state: State::Open,
        };
        let review = || preview(root, &scope, &item).unwrap();
        let path = review().path;
        assert!(!path.exists());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = tc.draw(gs::text().max_size(256));
        let existing = !skill && tc.draw(gs::booleans());
        if existing {
            fs::write(&path, &original).unwrap();
        }
        let plan = review();
        let revised = tc.draw(gs::booleans());
        let plan = if revised {
            plan.revise(&item, "Only for Rust projects.\nCheck Cargo.toml.")
                .unwrap()
        } else {
            plan
        };
        if tc.draw(gs::booleans()) {
            let other = root.join("other");
            fs::write(&other, &original).unwrap();
            if existing {
                fs::remove_file(&path).unwrap();
            }
            std::os::unix::fs::symlink(&other, &path).unwrap();
            assert!(plan.apply().is_err());
            assert!(preview(root, &scope, &item).is_err());
            assert_eq!(fs::read_to_string(other).unwrap(), original);
            return;
        }
        plan.apply().unwrap();
        let applied = fs::read_to_string(&path).unwrap();
        assert!(applied.contains(plan.revision.as_ref().unwrap_or(&item.action)));
        assert_eq!(review().revision, plan.revision);
        if revised && tc.draw(gs::booleans()) {
            fs::write(&path, applied.replace("Only for Rust", "Only for Go")).unwrap();
            assert!(preview(root, &scope, &item).is_err());
            return;
        }
        assert!(!existing || applied.starts_with(&original));
        assert!(review().installed);
        let undo = review();
        if tc.draw(gs::booleans()) {
            let edited = format!("{applied}{original}!");
            fs::write(&path, &edited).unwrap();
            assert!(undo.undo().is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        } else {
            undo.undo().unwrap();
            assert_eq!(fs::read_to_string(path).ok(), existing.then_some(original));
        }
    }
}
