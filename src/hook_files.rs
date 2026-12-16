//! Capability-relative, bounded settings updates. Never follow agent-directory symlinks.
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, DirBuilder, DirBuilderExt, OpenOptions, OpenOptionsExt};
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

const BYTES_MAX: u64 = 1 << 20;
static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

pub(crate) struct Target {
    directory: Dir,
    name: String,
    // Keep the cooperative directory lock alive throughout preflight and commit.
    _lock: Option<std::fs::File>,
}

pub(crate) type Plan = (Target, Option<Vec<u8>>, Option<Vec<u8>>);

pub(crate) fn commit(
    plans: &[Plan],
    finish: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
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
    pub(crate) fn open(path: &Path, create: bool, lock: bool) -> Result<Option<Self>, String> {
        if !path.is_absolute() || path.as_os_str().len() > 4096 {
            return Err("hook settings require an absolute path within 4096 bytes".into());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("invalid settings filename")?
            .to_owned();
        let parent = path.parent().ok_or("invalid settings directory")?;
        let mut directory = Dir::open_ambient_dir("/", cap_std::ambient_authority())
            .map_err(|_| "cannot open settings root")?;
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        for part in parent.components() {
            let Component::Normal(part) = part else {
                if part == Component::RootDir {
                    continue;
                }
                return Err("invalid settings directory".into());
            };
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
        let lock = if lock {
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .follow(FollowSymlinks::No)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
            let file = directory
                .open_with(".gentrail-local-hooks.lock", &options)
                .map_err(|_| "cannot open settings lock")?
                .into_std();
            validate_file(&file)?;
            file.try_lock().map_err(|_| "hook settings are busy")?;
            Some(file)
        } else {
            None
        };
        Ok(Some(Self {
            directory,
            name,
            _lock: lock,
        }))
    }

    pub(crate) fn read(&self) -> Result<Option<Vec<u8>>, String> {
        self.read_name(&self.name)
    }

    fn read_name(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .follow(FollowSymlinks::No)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
        let mut file = match self.directory.open_with(name, &options) {
            Ok(file) => file.into_std(),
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

    pub(crate) fn replace(
        &self,
        before: &Option<Vec<u8>>,
        after: &Option<Vec<u8>>,
    ) -> Result<(), String> {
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
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .follow(FollowSymlinks::No);
        let mut file = self
            .directory
            .open_with(&temporary, &options)
            .map_err(|_| "cannot create private settings temporary file")?;
        let result = (|| {
            file.write_all(bytes)
                .map_err(|_| "cannot write hook settings")?;
            file.sync_all().map_err(|_| "cannot sync hook settings")?;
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

fn validate_file(file: &std::fs::File) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect hook settings")?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > BYTES_MAX {
        return Err("hook settings must be a single-link regular file within one MiB".into());
    }
    Ok(())
}
