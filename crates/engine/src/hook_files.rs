//! Capability-relative, bounded settings updates. Never follow agent-directory symlinks.
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use cap_std::fs::{Dir, DirBuilder, OpenOptions};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const BYTES_MAX: u64 = 1 << 20;
static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

/// Explicit `flock(LOCK_UN)` on drop so a sibling thread's in-flight `fork()`
/// cannot keep a released BSD file lock alive until `execve()`.
pub struct FileLock(pub std::fs::File);

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub struct Target {
    directory: Dir,
    name: String,
    // Keep the cooperative directory lock alive throughout preflight and commit.
    _lock: Option<FileLock>,
}

pub type Plan = (Target, Option<Vec<u8>>, Option<Vec<u8>>);

pub fn commit(plans: &[Plan], finish: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    // Admit every document before changing any. Roll back only bytes still
    // equal to our update, never a concurrent writer's settings.
    let mut changed = 0;
    let result = plans
        .iter()
        .try_for_each(|(target, before, after)| {
            changed += 1;
            target.replace(before, after)
        })
        .and_then(|()| finish());
    if let Err(error) = result {
        let mut restored = true;
        for (target, before, after) in plans[..changed].iter().rev() {
            match target.read() {
                Ok(current) if &current == after => {
                    restored &= target.replace(after, before).is_ok();
                }
                Ok(current) if &current == before => {}
                _ => restored = false,
            }
        }
        return Err(if restored {
            error
        } else {
            "hook update incomplete. Run hooks status before retrying".into()
        });
    }
    Ok(())
}

impl Target {
    pub fn open(path: &Path, create: bool, lock: bool) -> Result<Option<Self>, String> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("invalid settings filename")?
            .to_owned();
        let parent = path.parent().ok_or("invalid settings directory")?;
        let Some(directory) = open_directory(parent, create)? else {
            return Ok(None);
        };
        let lock = if lock {
            let mut options = private_options();
            options.read(true).write(true).create(true);
            let file = directory
                .open_with(".gentrail-local-hooks.lock", &options)
                .map_err(|_| "cannot open settings lock")?;
            validate_file(&file)?;
            let file = file.into_std();
            for attempt in 0..=25 {
                match file.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) if attempt < 25 => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return Err("hook settings are busy".into()),
                }
            }
            Some(FileLock(file))
        } else {
            None
        };
        Ok(Some(Self {
            directory,
            name,
            _lock: lock,
        }))
    }

    pub fn read(&self) -> Result<Option<Vec<u8>>, String> {
        self.read_name(&self.name)
    }

    fn read_name(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let mut options = private_options();
        options.read(true);
        let mut file = match self.directory.open_with(name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot open hook settings without following symlinks".into()),
        };
        validate_file(&file)?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(BYTES_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read hook settings")?;
        if bytes.len() as u64 > BYTES_MAX {
            return Err("hook settings exceed one MiB".into());
        }
        Ok(Some(bytes))
    }

    pub fn replace(&self, before: &Option<Vec<u8>>, after: &Option<Vec<u8>>) -> Result<(), String> {
        if &self.read()? != before {
            return Err("hook settings changed. Run the command again".into());
        }
        if before == after {
            return Ok(());
        }
        let Some(bytes) = after else {
            return self
                .directory
                .remove_file(&self.name)
                .map_err(|_| "cannot remove owned hook file".into());
        };
        if bytes.len() as u64 > BYTES_MAX {
            return Err("updated hook settings exceed one MiB".into());
        }
        let sequence = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let temporary = format!(".gentrail-local-{}-{sequence}.tmp", std::process::id());
        let mut options = private_options();
        options.write(true).create_new(true);
        let mut file = self
            .directory
            .open_with(&temporary, &options)
            .map_err(|_| "cannot create private settings temporary file")?;
        let result = (|| {
            file.write_all(bytes)
                .map_err(|_| "cannot write hook settings")?;
            file.sync_all().map_err(|_| "cannot sync hook settings")?;
            // Windows cannot rename a file over an open handle's target, so close first.
            drop(file);
            if &self.read()? != before {
                return Err("hook settings changed. Run the command again".into());
            }
            self.directory
                .rename(&temporary, &self.directory, &self.name)
                .map_err(|_| "cannot replace hook settings".into())
        })();
        match self.directory.remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot clean up settings temporary file".into()),
        }
        result
    }
}

/// Opens an absolute directory one component at a time from its filesystem
/// root, refusing symlinked components. Missing components are created as
/// private directories when `create` is set. Otherwise the result is `None`.
pub fn open_directory(path: &Path, create: bool) -> Result<Option<Dir>, String> {
    let (root, parts) = split_root(path)?;
    let mut directory = Dir::open_ambient_dir(root, cap_std::ambient_authority())
        .map_err(|_| "cannot open settings root")?;
    let builder = private_directory_builder();
    for part in parts {
        if create {
            match directory.create_dir_with(part, &builder) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err("cannot create settings directory".into()),
            }
        }
        directory = match directory.open_dir_nofollow(part) {
            Ok(directory) => directory,
            Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(_) => return Err("settings directories must not be symlinks".into()),
        };
    }
    Ok(Some(directory))
}

/// Splits an absolute path into its root (`/`, `C:\`, `\\?\C:\` or a UNC
/// share) and the normal components below it.
fn split_root(path: &Path) -> Result<(PathBuf, Vec<&OsStr>), String> {
    if !path.is_absolute() || path.as_os_str().len() > 4096 {
        return Err("hook settings require an absolute path within 4096 bytes".into());
    }
    let mut root = PathBuf::new();
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir if parts.is_empty() => {
                root.push(component.as_os_str());
            }
            Component::Normal(part) => parts.push(part),
            _ => return Err("invalid settings directory".into()),
        }
    }
    debug_assert!(root.is_absolute());
    Ok((root, parts))
}

/// Directories readable only by the owner. Windows inherits the profile's ACL.
pub fn private_directory_builder() -> DirBuilder {
    #[cfg_attr(not(unix), expect(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    cap_std::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
}

/// Owner-only files that never follow a final symlink or block on a FIFO.
/// Windows inherits the profile's ACL and has no FIFOs or controlling terminals.
pub fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    options
}

fn validate_file(file: &cap_std::fs::File) -> Result<(), String> {
    // Metadata from an open handle carries the link count on every platform.
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect hook settings")?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > BYTES_MAX {
        return Err("hook settings must be a single-link regular file within one MiB".into());
    }
    Ok(())
}

pub fn user_home() -> Option<PathBuf> {
    let variable = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    #[cfg(windows)]
    if let Some(profile) = variable("USERPROFILE").or_else(|| {
        let mut drive = variable("HOMEDRIVE")?;
        drive.push(variable("HOMEPATH")?);
        Some(drive)
    }) {
        return Some(PathBuf::from(profile));
    }
    variable("HOME").map(PathBuf::from)
}

/// Canonicalizes without the Windows `\\?\` prefix for local drives. Shells
/// and agents cannot use verbatim paths as working directories.
pub fn canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    let canonical = path.canonicalize()?;
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut components = canonical.components();
        if let Some(Component::Prefix(prefix)) = components.next()
            && let Prefix::VerbatimDisk(letter) = prefix.kind()
        {
            let mut simple = PathBuf::from(format!("{}:\\", char::from(letter)));
            simple.push(components.as_path());
            return Ok(simple);
        }
    }
    Ok(canonical)
}

pub fn test_home() -> std::io::Result<tempfile::TempDir> {
    // The write guards reject symlinked ancestors, including macOS /var.
    tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
}

// Resolve one component at a time so no intermediate symlink is ever followed.
pub fn open_home(home: &Path) -> std::io::Result<Dir> {
    open_directory(home, false)
        .map_err(std::io::Error::other)?
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
}

#[cfg(unix)]
pub fn open_history_readonly(
    home: &Path,
    limit: i32,
) -> Result<Option<rusqlite::Connection>, String> {
    const DATABASE_ERROR: &str = "cannot read or update local history";
    use rusqlite::{Connection, OpenFlags};
    use std::os::unix::fs::MetadataExt;
    if !home.is_absolute() {
        return Err(DATABASE_ERROR.into());
    }
    let home = home.canonicalize().map_err(|_| DATABASE_ERROR)?;
    let directory = home.join(".gentrail");
    let path = directory.join("history.db");
    let owner = home.metadata().map_err(|_| DATABASE_ERROR)?.uid();
    for entry in [&directory, &path] {
        let metadata = match entry.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(_) => return Err(DATABASE_ERROR.into()),
        };
        if metadata.uid() != owner
            || metadata.mode() & 0o077 != 0
            || (if entry == &directory {
                !metadata.is_dir()
            } else {
                !metadata.is_file() || std::os::unix::fs::MetadataExt::nlink(&metadata) != 1
            })
        {
            return Err(DATABASE_ERROR.into());
        }
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| DATABASE_ERROR)?;
    db.busy_timeout(std::time::Duration::from_millis(20))
        .map_err(|_| DATABASE_ERROR)?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF")
        .map_err(|_| DATABASE_ERROR)?;
    db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, limit)
        .map_err(|_| DATABASE_ERROR)?;
    let application: u32 = db
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|_| DATABASE_ERROR)?;
    if application != 0x47545248 {
        return Err(DATABASE_ERROR.into());
    }
    Ok(Some(db))
}
