//! Explicit, opt-in updates from the official release repository.
use std::io::{Read, Write};
use std::path::Path;

use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const API: &str = "https://api.github.com/repos/aigentrail/gentrail-local/releases/latest";
const METADATA_LIMIT: u64 = 1024 * 1024;
const CHECKSUM_LIMIT: u64 = 64 * 1024;
const ARCHIVE_LIMIT: u64 = 128 * 1024 * 1024;
const BINARY_LIMIT: u64 = 256 * 1024 * 1024;

pub fn run(check_only: bool) -> Result<String, String> {
    run_with_fetch(check_only, &mut crate::network::get)
}

fn run_with_fetch(
    check_only: bool,
    fetch: &mut impl FnMut(&str, u64) -> Result<Vec<u8>, String>,
) -> Result<String, String> {
    let current = Version::parse(env!("CARGO_PKG_VERSION")).map_err(|error| error.to_string())?;
    let Some((tag, version)) = check_release(fetch, &current)? else {
        return Ok(format!(
            "gentrail {} is up to date.",
            gentrail_core::VERSION
        ));
    };
    if check_only {
        return Ok(format!(
            "gentrail {version} is available (installed: {}). Run gentrail update to install.",
            gentrail_core::VERSION
        ));
    }
    let target = target_asset(
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(any(target_env = "gnu", target_env = "musl")),
    )?;
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    validate_destination(&executable)?;
    let binary = download(fetch, &tag, target)?;
    replace_binary(&executable, &binary)?;
    Ok(format!(
        "Updated gentrail from {} to {version}. Agent hooks were not changed. Run gentrail doctor to check them.",
        gentrail_core::VERSION
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Asset {
    LinuxX86_64,
    LinuxArm64,
    MacX86_64,
    MacArm64,
    WindowsX86_64,
}

impl Asset {
    fn filename(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "gentrail-linux-x86_64.tar.gz",
            Self::LinuxArm64 => "gentrail-linux-aarch64.tar.gz",
            Self::MacX86_64 => "gentrail-darwin-x86_64.tar.gz",
            Self::MacArm64 => "gentrail-darwin-arm64.tar.gz",
            Self::WindowsX86_64 => "gentrail-windows-x86_64.tar.gz",
        }
    }

    fn entry_name(self) -> &'static [u8] {
        match self {
            Self::WindowsX86_64 => b"gentrail.exe",
            Self::LinuxX86_64 | Self::LinuxArm64 | Self::MacX86_64 | Self::MacArm64 => b"gentrail",
        }
    }
}

fn target_asset(os: &str, arch: &str, linux_abi_supported: bool) -> Result<Asset, String> {
    match (os, arch, linux_abi_supported) {
        ("linux", "x86_64", true) => Ok(Asset::LinuxX86_64),
        ("linux", "aarch64", true) => Ok(Asset::LinuxArm64),
        ("macos", "aarch64", _) => Ok(Asset::MacArm64),
        ("macos", "x86_64", _) => Ok(Asset::MacX86_64),
        ("windows", "x86_64", _) => Ok(Asset::WindowsX86_64),
        _ => Err("Self-update is unsupported for this OS, architecture, or ABI. Use your package manager.".into()),
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

fn check_release(
    fetch: &mut impl FnMut(&str, u64) -> Result<Vec<u8>, String>,
    current: &Version,
) -> Result<Option<(String, Version)>, String> {
    let bytes = fetch(API, METADATA_LIMIT)?;
    if bytes.len() as u64 > METADATA_LIMIT {
        return Err("Release metadata exceeds limit.".into());
    }
    let release: Release = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    if release.draft || release.prerelease || release.tag_name.len() > 128 {
        return Err("Latest release is not a supported stable release.".into());
    }
    let tag = &release.tag_name;
    if !tag.starts_with('v')
        || !tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
    {
        return Err("Invalid release tag.".into());
    }
    let version = Version::parse(&tag[1..]).map_err(|error| error.to_string())?;
    if !version.pre.is_empty() {
        return Err("Prerelease updates are not supported.".into());
    }
    if version.cmp_precedence(current).is_gt() {
        Ok(Some((release.tag_name, version)))
    } else {
        Ok(None)
    }
}

fn download(
    fetch: &mut impl FnMut(&str, u64) -> Result<Vec<u8>, String>,
    tag: &str,
    target: Asset,
) -> Result<Vec<u8>, String> {
    let asset = target.filename();
    let base = format!("https://github.com/aigentrail/gentrail-local/releases/download/{tag}");
    let sums = fetch(&format!("{base}/SHA256SUMS"), CHECKSUM_LIMIT)?;
    let expected = checksum(&sums, asset)?;
    let archive = fetch(&format!("{base}/{asset}"), ARCHIVE_LIMIT)?;
    if archive.len() as u64 > ARCHIVE_LIMIT || Sha256::digest(&archive).as_slice() != expected {
        return Err("Release archive checksum mismatch or size limit exceeded.".into());
    }
    let binary = unpack(&archive, target)?;
    validate_format(&binary, target)?;
    Ok(binary)
}

fn checksum(bytes: &[u8], asset: &str) -> Result<[u8; 32], String> {
    if bytes.len() as u64 > CHECKSUM_LIMIT {
        return Err("SHA256SUMS exceeds limit.".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    let mut result = None;
    for line in text.lines() {
        // Require canonical sha256sum names, including for unrelated assets.
        // This rejects alternate paths that could ambiguously name our asset.
        if line.len() < 67 || !line.is_ascii() {
            return Err("Malformed SHA256SUMS entry.".into());
        }
        let (digest, rest) = line.split_at(64);
        let name = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .ok_or("Malformed SHA256SUMS separator.")?;
        if !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            || name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            || name == "."
            || name == ".."
        {
            return Err("Malformed or ambiguous SHA256SUMS entry.".into());
        }
        if name == asset {
            if result.is_some() {
                return Err("Duplicate archive checksum.".into());
            }
            let mut decoded = [0; 32];
            for (index, byte) in decoded.iter_mut().enumerate() {
                let start = 2 * index;
                *byte = u8::from_str_radix(&digest[start..start + 2], 16)
                    .map_err(|error| error.to_string())?;
            }
            result = Some(decoded);
        }
    }
    result.ok_or_else(|| "Release archive checksum is missing.".into())
}

fn unpack(archive: &[u8], target: Asset) -> Result<Vec<u8>, String> {
    // Bound decompression even when the header lies. Parse the physical layout
    // rather than accepting tar extensions, hidden entries, or trailing payloads.
    let mut bytes = Vec::new();
    flate2::read::MultiGzDecoder::new(archive)
        .take(BINARY_LIMIT + 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > BINARY_LIMIT + 1024 * 1024 || bytes.len() < 1536 {
        return Err("Invalid or oversized release archive.".into());
    }
    let header = tar::Header::from_byte_slice(&bytes[..512]);
    let sum: u32 = bytes[..512]
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                32
            } else {
                u32::from(*byte)
            }
        })
        .sum();
    let mode = header.mode().map_err(|error| error.to_string())?;
    let missing_exec = target != Asset::WindowsX86_64 && mode & 0o111 == 0;
    if header.cksum().map_err(|error| error.to_string())? != sum
        || header.path_bytes().as_ref() != target.entry_name()
        || !matches!(header.entry_type().as_byte(), 0 | b'0')
        || header.link_name_bytes().is_some()
        || missing_exec
        || mode & 0o6000 != 0
    {
        return Err("Archive must contain only one regular gentrail executable.".into());
    }
    let size = header.size().map_err(|error| error.to_string())?;
    if size == 0 || size > BINARY_LIMIT {
        return Err("Invalid executable size.".into());
    }
    let end = 512 + usize::try_from(size).map_err(|error| error.to_string())?;
    let padded_end = end.div_ceil(512) * 512;
    if bytes.len() < padded_end + 1024
        || bytes.len() % 512 != 0
        || bytes[end..].iter().any(|byte| *byte != 0)
    {
        return Err("Archive has extra entries, invalid padding, or truncated data.".into());
    }
    Ok(bytes[512..end].to_vec())
}

fn validate_format(binary: &[u8], asset: Asset) -> Result<(), String> {
    let elf = |machine| {
        binary.len() >= 64
            && &binary[..7] == b"\x7fELF\x02\x01\x01"
            && matches!(binary[16..18], [2 | 3, 0])
            && binary[18..20] == [machine, 0]
            && binary[20..24] == [1, 0, 0, 0]
            && binary[52..54] == [64, 0]
    };
    let macho = |cpu| binary.starts_with(&[0xcf, 0xfa, 0xed, 0xfe, cpu, 0, 0, 1]);
    let pe_amd64 = || {
        if binary.len() < 64 || &binary[..2] != b"MZ" {
            return false;
        }
        let offset = u32::from_le_bytes([binary[60], binary[61], binary[62], binary[63]]) as usize;
        let Some(pe) = offset
            .checked_add(26)
            .and_then(|end| binary.get(offset..end))
        else {
            return false;
        };
        let characteristics = u16::from_le_bytes([pe[22], pe[23]]);
        &pe[..4] == b"PE\0\0"
            && pe[4..6] == [0x64, 0x86]
            && characteristics & 0x0002 != 0
            && characteristics & 0x2000 == 0
            && pe[24..26] == [0x0b, 0x02]
    };
    let valid = match asset {
        Asset::LinuxX86_64 => elf(62),
        Asset::LinuxArm64 => elf(183),
        Asset::MacX86_64 => macho(7),
        Asset::MacArm64 => macho(12),
        Asset::WindowsX86_64 => pe_amd64(),
    };
    if valid {
        Ok(())
    } else {
        Err("Release executable does not match the target format.".into())
    }
}

fn validate_destination(path: &Path) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.permissions().readonly() {
        return Err("Self-update requires a writable regular executable.".into());
    }
    let canonical = crate::hooks::canonicalize(path).map_err(|error| error.to_string())?;
    if is_system_managed(&canonical) {
        return Err("This executable is system managed. Use its package manager.".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o6000 != 0 || metadata.uid() != caller_uid()? {
            return Err("Refusing to replace a set-id or differently owned executable.".into());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn caller_uid() -> Result<u32, String> {
    // Avoid unsafe uid calls: ownership of a fresh file reflects the caller.
    let file = tempfile::tempfile().map_err(|error| error.to_string())?;
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata().map_err(|error| error.to_string())?.uid())
}

fn replace_binary(path: &Path, binary: &[u8]) -> Result<(), String> {
    validate_destination(path)?;
    let parent = path.parent().ok_or("Executable has no parent directory.")?;
    #[cfg(unix)]
    let original = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
    temporary
        .write_all(binary)
        .map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|error| error.to_string())?;
    }
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    validate_destination(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let now = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        if original.dev() != now.dev() || original.ino() != now.ino() {
            return Err("Executable changed during update.".into());
        }
    }
    #[cfg(unix)]
    {
        temporary.persist(path).map_err(|error| error.to_string())?;
    }
    #[cfg(not(unix))]
    {
        // Windows refuses to overwrite a running executable, but permits
        // renaming it out of the way in the same directory first.
        match temporary.persist(path) {
            Ok(_) => {}
            Err(persist_error) => {
                let backup = parent.join(format!(".gentrail-old-{}.exe", std::process::id()));
                let _ = std::fs::remove_file(&backup);
                std::fs::rename(path, &backup).map_err(|_| persist_error.error.to_string())?;
                if let Err(error) = persist_error.file.persist(path) {
                    let _ = std::fs::rename(&backup, path);
                    return Err(error.error.to_string());
                }
                let _ = std::fs::remove_file(&backup);
            }
        }
    }
    Ok(())
}

fn is_system_managed(canonical: &Path) -> bool {
    #[cfg(windows)]
    {
        let text = canonical.to_string_lossy().to_ascii_lowercase();
        let matches = |prefix: &str| {
            let prefix = prefix.trim_end_matches(['\\', '/']).to_ascii_lowercase();
            !prefix.is_empty()
                && (text == prefix
                    || text
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| rest.starts_with(['\\', '/'])))
        };
        for variable in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(value) = std::env::var_os(variable)
                && matches(&value.to_string_lossy())
            {
                return true;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        [
            "/nix/store",
            "/usr",
            "/bin",
            "/sbin",
            "/opt",
            "/System",
            "/Library",
            "/Applications",
        ]
        .iter()
        .any(|prefix| canonical.starts_with(prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: &str = "gentrail-linux-x86_64.tar.gz";

    fn executable() -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16] = 3;
        bytes[18] = 62;
        bytes[20] = 1;
        bytes[52] = 64;
        bytes
    }

    fn compress(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes)?;
        Ok(encoder.finish()?)
    }

    fn archive_raw(
        name: &[u8],
        kind: u8,
        size: u64,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes()[..100].fill(0);
        header.as_mut_bytes()[..name.len()].copy_from_slice(name);
        header.set_size(size);
        header.set_mode(0o755);
        header.set_entry_type(tar::EntryType::new(kind));
        header.set_cksum();
        let mut bytes = header.as_bytes().to_vec();
        bytes.extend(executable());
        bytes.resize(2048, 0);
        Ok(bytes)
    }

    fn sums(archive: &[u8]) -> Vec<u8> {
        format!("{:x}  {ASSET}\n", Sha256::digest(archive)).into_bytes()
    }

    #[hegel::test]
    #[allow(clippy::unwrap_used)]
    fn only_newer_stable_releases_are_offered(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let version = || std::array::from_fn::<_, 3, _>(|_| tc.draw(gs::integers::<u64>()));
        let current = version();
        let candidate = if tc.draw(gs::booleans()) {
            current
        } else {
            version()
        };
        let [major, minor, patch] = candidate;
        let tag = format!("v{major}.{minor}.{patch}");
        let installed = Version::new(current[0], current[1], current[2]);
        let mut calls = 0;
        let message = run_with_fetch(true, &mut |url, limit| {
            calls += 1;
            assert_eq!((url, limit), (API, METADATA_LIMIT));
            Ok(serde_json::to_vec(&serde_json::json!({
                "tag_name": tag, "draft": false, "prerelease": false,
                "assets": [{"browser_download_url": "http://invalid"}]
            }))
            .unwrap())
        })
        .unwrap();
        assert_eq!(calls, 1);
        let package = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        assert!(message.contains(&package.to_string()));
        if Version::new(major, minor, patch) > package {
            assert!(message.contains(&tag[1..]));
        }
        let check = |tag: &str, draft: bool, prerelease: bool| {
            let bytes = serde_json::to_vec(
                &serde_json::json!({"tag_name":tag,"draft":draft,"prerelease":prerelease}),
            )
            .unwrap();
            check_release(&mut |_, _| Ok(bytes.clone()), &installed)
        };
        for stable in [&tag, &format!("{tag}+build")] {
            assert_eq!(
                check(stable, false, false).unwrap().is_some(),
                candidate > current
            );
        }
        assert!(check(&tag, true, false).is_err());
        assert!(check(&tag, false, true).is_err());
        for invalid in [
            format!("{tag}-beta"),
            format!("{tag}/evil"),
            tag[1..].to_owned(),
            format!("v0{}", &tag[1..]),
        ] {
            assert!(check(&invalid, false, false).is_err());
        }
    }

    fn pe_executable() -> Vec<u8> {
        let mut bytes = vec![0; 90];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&0x0002_u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x020b_u16.to_le_bytes());
        bytes
    }

    // Exhaustive: Cross all supported targets with every truncated or altered header field.
    #[test]
    fn executable_headers_identify_exactly_one_supported_target() -> Result<(), String> {
        let targets = [
            ("linux", "x86_64", "linux-x86_64", 62),
            ("linux", "aarch64", "linux-aarch64", 183),
            ("macos", "aarch64", "darwin-arm64", 12),
            ("macos", "x86_64", "darwin-x86_64", 7),
            ("windows", "x86_64", "windows-x86_64", 0),
        ];
        for (os, arch, name, machine) in targets {
            let asset = target_asset(os, arch, true)?;
            assert_eq!(asset.filename(), format!("gentrail-{name}.tar.gz"));
            assert_eq!(target_asset(os, arch, false).is_ok(), os != "linux");
            assert!(target_asset("freebsd", arch, true).is_err());
            for unsupported in ["x86", "arm", "riscv64"] {
                assert!(target_asset(os, unsupported, true).is_err());
            }
            let (binary, identity): (Vec<u8>, Vec<usize>) = match os {
                "linux" => {
                    let mut binary = executable();
                    binary[18] = machine;
                    validate_format(&binary, asset)?;
                    binary[16] = 2;
                    (binary, (0..7).chain(16..24).chain(52..54).collect())
                }
                "macos" => (
                    vec![0xcf, 0xfa, 0xed, 0xfe, machine, 0, 0, 1],
                    (0..8).collect(),
                ),
                _ => {
                    let binary = pe_executable();
                    let mut dll = binary.clone();
                    dll[87] |= 0x20;
                    assert!(validate_format(&dll, asset).is_err());
                    (binary, (0..2).chain(60..70).chain(86..90).collect())
                }
            };
            for (other_os, other_arch, _, _) in targets {
                let other = target_asset(other_os, other_arch, true)?;
                assert_eq!(validate_format(&binary, other).is_ok(), other == asset);
            }
            for length in 0..binary.len() {
                assert!(validate_format(&binary[..length], asset).is_err());
            }
            for index in identity {
                let mut invalid = binary.clone();
                invalid[index] ^= 0xff;
                assert!(validate_format(&invalid, asset).is_err(), "{index}");
            }
        }
        assert!(target_asset("windows", "aarch64", true).is_err());
        Ok(())
    }

    #[hegel::test]
    fn checksums_require_one_canonical_entry(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let bytes = tc.draw(gs::vecs(gs::integers::<u8>()).max_size(256));
        let digest = Sha256::digest(&bytes);
        let separator = tc.draw(gs::sampled_from(vec!["  ", " *"]));
        let line = format!("{digest:x}{separator}{ASSET}\n");
        let copies = tc.draw(gs::integers::<u8>().max_value(4));
        let manifest = line.repeat(usize::from(copies));
        let result = checksum(manifest.as_bytes(), ASSET);
        assert_eq!(result.is_ok(), copies == 1);
        if let Ok(decoded) = result {
            assert_eq!(decoded.as_slice(), digest.as_slice());
        }
        let prefix = tc.draw(gs::sampled_from(vec!["./", "../", "dir/", "/"]));
        let alias = format!("{digest:x}{separator}{prefix}{ASSET}\n");
        let index = usize::from(tc.draw(gs::integers::<u8>().max_value(63)));
        let mut corrupt = line.clone().into_bytes();
        corrupt[index] = b'z';
        assert!(checksum(&corrupt, ASSET).is_err());
        for malformed in [alias.as_bytes(), &line.as_bytes()[..=index]] {
            let mixed = [line.as_bytes(), malformed].concat();
            assert!(checksum(&mixed, ASSET).is_err());
        }
    }

    // Integration: Reject a valid archive with a different digest before installation.
    #[test]
    fn checksum_and_download_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let archive = compress(&archive_raw(b"gentrail", b'0', 64)?)?;
        let good = sums(&archive);
        assert!(checksum(&vec![b'x'; CHECKSUM_LIMIT as usize + 1], ASSET).is_err());
        let base = "https://github.com/aigentrail/gentrail-local/releases/download/v2.0.0";
        let mut calls = 0;
        let binary = download(
            &mut |url, limit| {
                calls += 1;
                if calls == 1 {
                    assert_eq!(url, format!("{base}/SHA256SUMS"));
                    assert_eq!(limit, CHECKSUM_LIMIT);
                    Ok(good.clone())
                } else {
                    assert_eq!(url, format!("{base}/{ASSET}"));
                    assert_eq!(limit, ARCHIVE_LIMIT);
                    Ok(archive.clone())
                }
            },
            "v2.0.0",
            Asset::LinuxX86_64,
        )?;
        assert_eq!(binary, executable());
        assert_eq!(calls, 2);
        // A different, otherwise valid executable must be rejected by the
        // checksum itself, not merely by gzip, tar or executable validation.
        let mut altered = archive_raw(b"gentrail", b'0', 64)?;
        altered[512 + 32] = 1;
        let altered = compress(&altered)?;
        assert!(unpack(&altered, Asset::LinuxX86_64).is_ok());
        assert!(
            download(
                &mut |url, _| if url.ends_with("SHA256SUMS") {
                    Ok(good.clone())
                } else {
                    Ok(altered.clone())
                },
                "v2.0.0",
                Asset::LinuxX86_64,
            )
            .is_err()
        );
        for fail_at in 1..=2 {
            let mut calls = 0;
            assert!(
                download(
                    &mut |_, _| {
                        calls += 1;
                        if calls == fail_at {
                            Err("partial network failure".into())
                        } else {
                            Ok(good.clone())
                        }
                    },
                    "v2.0.0",
                    Asset::LinuxX86_64
                )
                .is_err()
            );
            assert_eq!(calls, fail_at);
        }
        assert!(
            download(
                &mut |url, _| if url.ends_with("SHA256SUMS") {
                    Ok(good.clone())
                } else {
                    Ok(b"corrupt".to_vec())
                },
                "v2.0.0",
                Asset::LinuxX86_64
            )
            .is_err()
        );
        Ok(())
    }

    // Regression: Reject unsafe tar layouts even when gzip decompression succeeds.
    #[test]
    fn archives_reject_unsafe_layouts_and_corruption() -> Result<(), Box<dyn std::error::Error>> {
        let raw = archive_raw(b"gentrail", b'0', 64)?;
        assert_eq!(unpack(&compress(&raw)?, Asset::LinuxX86_64)?, executable());
        let win_raw = archive_raw(b"gentrail.exe", b'0', 64)?;
        assert_eq!(
            unpack(&compress(&win_raw)?, Asset::WindowsX86_64)?,
            executable()
        );
        assert!(unpack(&compress(&win_raw)?, Asset::LinuxX86_64).is_err());
        assert!(unpack(&compress(&raw)?, Asset::WindowsX86_64).is_err());
        for name in [
            b"../gentrail".as_slice(),
            b"/gentrail",
            b"./gentrail",
            b"other",
        ] {
            assert!(
                unpack(
                    &compress(&archive_raw(name, b'0', 64)?)?,
                    Asset::LinuxX86_64
                )
                .is_err()
            );
        }
        for &kind in b"125xgLS" {
            assert!(
                unpack(
                    &compress(&archive_raw(b"gentrail", kind, 64)?)?,
                    Asset::LinuxX86_64
                )
                .is_err()
            );
        }
        for size in [0, BINARY_LIMIT + 1, 4096] {
            assert!(
                unpack(
                    &compress(&archive_raw(b"gentrail", b'0', size)?)?,
                    Asset::LinuxX86_64
                )
                .is_err()
            );
        }
        let mut duplicate = raw[..1024].to_vec();
        duplicate.extend(&raw);
        assert!(unpack(&compress(&duplicate)?, Asset::LinuxX86_64).is_err());
        for mode in [0o644, 0o4755, 0o2755] {
            let mut unsafe_mode = raw.clone();
            let header = tar::Header::from_byte_slice(&raw[..512]);
            let mut header = header.clone();
            header.set_mode(mode);
            header.set_cksum();
            unsafe_mode[..512].copy_from_slice(header.as_bytes());
            assert!(unpack(&compress(&unsafe_mode)?, Asset::LinuxX86_64).is_err());
        }
        let mut bad_header = raw.clone();
        bad_header[0] ^= 1;
        assert!(unpack(&compress(&bad_header)?, Asset::LinuxX86_64).is_err());
        let mut compressed = compress(&raw)?;
        let index = compressed.len() - 8;
        compressed[index] ^= 1;
        assert!(unpack(&compressed, Asset::LinuxX86_64).is_err());
        assert!(unpack(&compress(&raw[..1024])?, Asset::LinuxX86_64).is_err());
        Ok(())
    }

    #[cfg(unix)]
    // Integration: Preserve the installed executable across failed replacement.
    #[test]
    fn atomic_replacement_and_failure_preserve_original() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("gentrail");
        std::fs::write(&path, b"original")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        let original_handle = std::fs::File::open(&path)?;
        replace_binary(&path, b"replacement")?;
        assert_eq!(std::fs::read(&path)?, b"replacement");
        let mut old = Vec::new();
        (&original_handle).read_to_end(&mut old)?;
        assert_eq!(old, b"original");
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o7777,
            0o755
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o555))?;
        assert!(replace_binary(&path, b"bad").is_err());
        assert_eq!(std::fs::read(&path)?, b"replacement");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        let link = directory.path().join("link");
        symlink(&path, &link)?;
        assert!(replace_binary(&link, b"bad").is_err());
        assert!(replace_binary(directory.path(), b"bad").is_err());
        assert_eq!(std::fs::read(&path)?, b"replacement");
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 2);
        Ok(())
    }
}
