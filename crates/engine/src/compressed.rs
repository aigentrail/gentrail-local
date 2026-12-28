//! Codex compresses a session a week after its last change, and replaces
//! `<name>.jsonl` with `<name>.jsonl.zst`. It is still the same session.
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
};

const SUFFIX: &str = ".zst";

/// The name that a compressed session had before.
pub fn plain_name(name: &str) -> Option<&str> {
    name.strip_suffix(SUFFIX)
        .filter(|name| name.ends_with(".jsonl"))
}

pub fn plain_path(path: &Path) -> Option<PathBuf> {
    Some(path.with_file_name(plain_name(path.file_name()?.to_str()?)?))
}

/// Whether the session with this plain path exists in either form.
pub fn session_exists(plain: &Path) -> bool {
    let mut compressed = plain.as_os_str().to_owned();
    compressed.push(SUFFIX);
    plain.exists() || Path::new(&compressed).exists()
}

/// Opens a session in either form.
pub fn open(path: &Path) -> io::Result<Box<dyn Read>> {
    let file = File::open(path)?;
    Ok(if plain_path(path).is_some() {
        Box::new(Decoder::new(BufReader::new(file)))
    } else {
        Box::new(file)
    })
}

/// Reads the original bytes without holding more than one window in memory.
/// A damaged or shortened file ends with an error, never as a short session.
pub struct Decoder<R> {
    source: R,
    frame: FrameDecoder,
    started: bool,
}

impl<R: BufRead> Decoder<R> {
    pub fn new(source: R) -> Self {
        Self {
            source,
            frame: FrameDecoder::new(),
            started: false,
        }
    }
}

impl<R: BufRead> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.frame.can_collect() == 0 {
            if self.frame.is_finished() {
                // An empty file isn't a compressed session.
                if self.started && self.source.fill_buf()?.is_empty() {
                    return Ok(0);
                }
                self.frame
                    .init(&mut self.source)
                    .map_err(io::Error::other)?;
                self.started = true;
            }
            self.frame
                .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                .map_err(io::Error::other)?;
        }
        self.frame.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Written by the zstd command line tool at level 3 without a checksum, as
    // Codex does.
    const PLAIN: &[u8] = include_bytes!("../../../tests/fixtures/codex.jsonl");
    const COMPRESSED: &[u8] = include_bytes!("../../../tests/fixtures/codex.jsonl.zst");

    fn decode(bytes: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        Decoder::new(bytes).read_to_end(&mut out)?;
        Ok(out)
    }

    // Integration: Decode single-frame and concatenated zstd Codex transcript fixtures.
    #[test]
    fn decodes_every_frame() -> io::Result<()> {
        assert_eq!(decode(COMPRESSED)?, PLAIN);
        assert_eq!(decode(&COMPRESSED.repeat(2))?, PLAIN.repeat(2));
        Ok(())
    }

    // Exhaustive: Every truncated prefix, plain file, and trailing byte after a zstd frame must error.
    #[test]
    fn a_shortened_or_damaged_file_is_an_error() {
        for len in 0..COMPRESSED.len() {
            assert!(decode(&COMPRESSED[..len]).is_err(), "{len} bytes");
        }
        assert!(decode(PLAIN).is_err());
        assert!(decode(&[COMPRESSED, b"x"].concat()).is_err());
    }

    // Exhaustive: Verify plain_name accepts only .jsonl.zst and rejects all other extensions.
    #[test]
    fn only_compressed_sessions_have_a_plain_name() {
        assert_eq!(plain_name("a.jsonl.zst"), Some("a.jsonl"));
        for name in ["a.jsonl", "a.zst", "a.jsonl.gz", "a.txt.zst"] {
            assert_eq!(plain_name(name), None, "{name}");
        }
    }
}
