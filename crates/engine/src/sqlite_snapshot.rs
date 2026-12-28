//! Stream a SQLite main file and committed WAL frames into a private temporary
//! snapshot file using fixed-size buffers (O(1) RAM regardless of DB size).

use std::io::{Read, Seek, SeekFrom, Write};
use tempfile::NamedTempFile;

const COPY_BUF_BYTES: usize = 64 * 1024;
/// SQLite's architectural maximum database page count (`2^30 - 1`).
const SQLITE_PAGE_COUNT_MAX: u64 = 1_073_741_823;

pub(crate) fn materialize_to_file<D, W>(
    database: &mut D,
    wal: Option<&mut W>,
) -> Result<NamedTempFile, String>
where
    D: Read + Seek,
    W: Read + Seek,
{
    let db_len = database
        .seek(SeekFrom::End(0))
        .map_err(|_| "cannot inspect conversation database size".to_owned())?;
    if db_len < 100 {
        return Err("invalid conversation database header".into());
    }
    database
        .seek(SeekFrom::Start(0))
        .map_err(|_| "cannot rewind conversation database".to_owned())?;
    let mut header = [0_u8; 100];
    database
        .read_exact(&mut header)
        .map_err(|_| "invalid conversation database header".to_owned())?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err("invalid conversation database header".into());
    }
    let page_size = match u16::from_be_bytes([header[16], header[17]]) {
        1 => 65_536_usize,
        value => usize::from(value),
    };
    if !(512..=65_536).contains(&page_size)
        || !page_size.is_power_of_two()
        || !db_len.is_multiple_of(page_size as u64)
    {
        return Err("invalid conversation database size".into());
    }
    if !matches!((header[18], header[19]), (1, 1) | (2, 2)) {
        return Err("invalid conversation database journal mode".into());
    }

    let mut out =
        NamedTempFile::new().map_err(|_| "cannot create conversation snapshot".to_owned())?;
    let mut copy_buf = vec![0_u8; COPY_BUF_BYTES];
    // Write the already-read 100-byte header, then stream the remainder.
    out.as_file_mut()
        .write_all(&header)
        .map_err(|_| "cannot write conversation snapshot".to_owned())?;
    let mut copied = 100_u64;
    while copied < db_len {
        let want = (db_len - copied).min(copy_buf.len() as u64) as usize;
        let n = database
            .read(&mut copy_buf[..want])
            .map_err(|_| "cannot read conversation database".to_owned())?;
        if n == 0 {
            return Err("truncated conversation database".into());
        }
        out.as_file_mut()
            .write_all(&copy_buf[..n])
            .map_err(|_| "cannot write conversation snapshot".to_owned())?;
        copied += n as u64;
    }

    if let Some(wal) = wal {
        let wal_len = wal
            .seek(SeekFrom::End(0))
            .map_err(|_| "cannot inspect conversation journal size".to_owned())?;
        if wal_len > 0 {
            if header[18] != 2 {
                return Err("conversation journal does not match database mode".into());
            }
            apply_wal_streaming(out.as_file_mut(), db_len, wal, wal_len, page_size)?;
        }
    }

    // Openable with `mode=ro&immutable=1` without searching for a WAL.
    out.as_file_mut()
        .seek(SeekFrom::Start(18))
        .map_err(|_| "cannot finalize conversation snapshot".to_owned())?;
    out.as_file_mut()
        .write_all(&[1, 1])
        .map_err(|_| "cannot finalize conversation snapshot".to_owned())?;
    out.as_file_mut()
        .flush()
        .map_err(|_| "cannot finalize conversation snapshot".to_owned())?;
    Ok(out)
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn checksum(bytes: &[u8], little_endian: bool, seed: (u32, u32)) -> (u32, u32) {
    debug_assert!(bytes.len().is_multiple_of(8));
    let (mut first, mut second) = seed;
    for pair in bytes.as_chunks::<8>().0 {
        let left = if little_endian {
            word(&pair[..4]).swap_bytes()
        } else {
            word(&pair[..4])
        };
        let right = if little_endian {
            word(&pair[4..]).swap_bytes()
        } else {
            word(&pair[4..])
        };
        first = first.wrapping_add(left).wrapping_add(second);
        second = second.wrapping_add(right).wrapping_add(first);
    }
    (first, second)
}

fn apply_wal_streaming<W: Read + Seek>(
    out: &mut std::fs::File,
    db_len: u64,
    wal: &mut W,
    wal_len: u64,
    page_size: usize,
) -> Result<(), String> {
    if wal_len < 32 {
        return Err("invalid conversation journal header".into());
    }
    wal.seek(SeekFrom::Start(0))
        .map_err(|_| "cannot rewind conversation journal".to_owned())?;
    let mut wal_header = [0_u8; 32];
    wal.read_exact(&mut wal_header)
        .map_err(|_| "invalid conversation journal header".to_owned())?;
    if word(&wal_header[4..8]) != 3_007_000 || word(&wal_header[8..12]) as usize != page_size {
        return Err("invalid conversation journal header".into());
    }
    let little_endian = match word(&wal_header[..4]) {
        0x377f_0682 => true,
        0x377f_0683 => false,
        _ => return Err("invalid conversation journal header".into()),
    };
    let mut rolling = checksum(&wal_header[..24], little_endian, (0, 0));
    if rolling != (word(&wal_header[24..28]), word(&wal_header[28..32])) {
        return Err("invalid conversation journal checksum".into());
    }

    let frame_size = page_size + 24;
    let total_frames = (wal_len - 32) / frame_size as u64;
    // Conservation invariant: each WAL frame writes at most one new page, so a
    // valid commit cannot claim more pages than original DB pages + WAL frames.
    let max_valid_pages = (db_len / page_size as u64)
        .saturating_add(total_frames)
        .min(SQLITE_PAGE_COUNT_MAX);

    let mut frame = vec![0_u8; frame_size];
    let mut committed: Option<(u64, u64)> = None;
    for index in 0..total_frames {
        wal.read_exact(&mut frame)
            .map_err(|_| "cannot read conversation journal frame".to_owned())?;
        let page = word(&frame[..4]);
        let pages = word(&frame[4..8]);
        // SQLite restarts a WAL without truncating old physical frames. Salt
        // or checksum mismatches terminate recovery, preserving prior commits.
        if frame[8..16] != wal_header[16..24] {
            break;
        }
        rolling = checksum(&frame[..8], little_endian, rolling);
        rolling = checksum(&frame[24..], little_endian, rolling);
        if rolling != (word(&frame[16..20]), word(&frame[20..24])) {
            break;
        }
        if page == 0 {
            break;
        }
        if u64::from(page) > max_valid_pages || u64::from(pages) > max_valid_pages {
            return Err("conversation journal page limit exceeded".into());
        }
        if pages != 0 {
            let size = u64::from(pages)
                .checked_mul(page_size as u64)
                .ok_or("conversation journal page limit exceeded")?;
            committed = Some((index + 1, size));
        }
    }

    if let Some((frames, size)) = committed {
        out.set_len(size)
            .map_err(|_| "cannot resize conversation snapshot".to_owned())?;
        wal.seek(SeekFrom::Start(32))
            .map_err(|_| "cannot rewind conversation journal".to_owned())?;
        for _ in 0..frames {
            wal.read_exact(&mut frame)
                .map_err(|_| "cannot replay conversation journal frame".to_owned())?;
            let page = u64::from(word(&frame[..4]));
            let offset = (page - 1) * page_size as u64;
            // Later commits may truncate pages written by an earlier commit.
            if offset < size {
                out.seek(SeekFrom::Start(offset))
                    .map_err(|_| "cannot seek conversation snapshot".to_owned())?;
                out.write_all(&frame[24..])
                    .map_err(|_| "cannot apply conversation journal frame".to_owned())?;
            }
        }
    }
    // An incomplete final frame or complete uncommitted frames are not replayed.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, OpenFlags};
    use std::fs;
    use std::io::Cursor;

    fn open_snapshot(file: &NamedTempFile) -> Result<Connection, rusqlite::Error> {
        let uri = format!("file:{}?mode=ro&immutable=1", file.path().display());
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    }

    fn materialize_bytes(database: Vec<u8>, wal: Option<&[u8]>) -> Result<Vec<u8>, String> {
        let mut db = Cursor::new(database);
        let mut wal_cursor = wal.map(Cursor::new);
        let file = materialize_to_file(&mut db, wal_cursor.as_mut())?;
        fs::read(file.path()).map_err(|e| e.to_string())
    }

    // Integration: Read only the active generation of a restarted SQLite WAL.
    #[test]
    fn restarted_wal_ignores_old_generation_tail() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::TempDir::new()?;
        let path = directory.path().join("conversation.db");
        let connection = Connection::open(&path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")?;
        connection.execute_batch(include_str!("../../../tests/fixtures/agy.sql"))?;
        connection.execute_batch(
            "CREATE TABLE pressure (value TEXT); INSERT INTO pressure VALUES ('initial');",
        )?;
        for index in 0..8 {
            connection.execute(
                "UPDATE pressure SET value=?1",
                [format!("{index}{}", "x".repeat(8192))],
            )?;
        }
        connection.execute_batch("PRAGMA wal_checkpoint(RESTART);")?;
        connection.execute("UPDATE pressure SET value=?1", ["after-restart"])?;
        let mut db_file = fs::File::open(&path)?;
        let mut wal_file = fs::File::open(path.with_extension("db-wal"))?;
        let wal = fs::read(path.with_extension("db-wal"))?;
        let page_size = word(&wal[8..12]) as usize;
        assert!(
            wal[32..]
                .chunks_exact(page_size + 24)
                .any(|frame| frame[8..16] != wal[16..24]),
            "fixture must retain complete old-generation frames"
        );
        let snap_file = materialize_to_file(&mut db_file, Some(&mut wal_file))?;
        let snapshot = open_snapshot(&snap_file)?;
        let live: String =
            connection.query_row("SELECT value FROM pressure", [], |row| row.get(0))?;
        let recovered: String =
            snapshot.query_row("SELECT value FROM pressure", [], |row| row.get(0))?;
        assert_eq!(live, recovered);
        assert_eq!(recovered, "after-restart");
        Ok(())
    }

    // Integration: Stream-materialize a database larger than the old 512 MiB cap in O(1) RAM.
    #[test]
    fn streaming_materialize_handles_databases_beyond_512_mib()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::TempDir::new()?;
        let path = directory.path().join("giant.db");
        let connection = Connection::open(&path)?;
        connection.execute_batch("CREATE TABLE steps(idx INTEGER, step_payload BLOB)")?;
        drop(connection);
        // Extend sparsely to 520 MiB (> old 512 MiB FILE_BYTES_MAX) on a page boundary.
        let target_len: u64 = 520 << 20;
        let file = fs::OpenOptions::new().write(true).open(&path)?;
        file.set_len(target_len)?;
        drop(file);
        let mut db_file = fs::File::open(&path)?;
        let snap = materialize_to_file::<_, fs::File>(&mut db_file, None)?;
        assert_eq!(snap.as_file().metadata()?.len(), target_len);
        Ok(())
    }

    // Integration: Check SQLite commit visibility and corrupt WAL handling.
    #[test]
    fn committed_wal_snapshot_and_corruption_bounds() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::TempDir::new()?;
        let path = directory.path().join("conversation.db");
        let connection = Connection::open(&path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")?;
        connection.execute_batch(include_str!("../../../tests/fixtures/agy.sql"))?;
        let database = fs::read(&path)?;
        let wal = fs::read(path.with_extension("db-wal"))?;
        let snap_file = materialize_to_file(
            &mut Cursor::new(database.clone()),
            Some(&mut Cursor::new(wal.clone())),
        )?;
        let expected = fs::read(snap_file.path())?;
        let snapshot = open_snapshot(&snap_file)?;
        let count: u32 = snapshot.query_row("SELECT count(*) FROM steps", [], |row| row.get(0))?;
        assert_eq!(count, 6);
        let mut partial = wal.clone();
        partial.extend_from_slice(&[0; 23]);
        assert_eq!(
            materialize_bytes(database.clone(), Some(&partial))?,
            expected
        );
        let page_size = word(&wal[8..12]) as usize;
        let frame_size = page_size + 24;
        let mut uncommitted = wal[wal.len() - frame_size..].to_vec();
        uncommitted[4..8].fill(0);
        uncommitted[frame_size - 1] ^= 1;
        let seed = (word(&uncommitted[16..20]), word(&uncommitted[20..24]));
        let little = word(&wal[..4]) == 0x377f_0682;
        let next = checksum(&uncommitted[..8], little, seed);
        let next = checksum(&uncommitted[24..], little, next);
        uncommitted[16..20].copy_from_slice(&next.0.to_be_bytes());
        uncommitted[20..24].copy_from_slice(&next.1.to_be_bytes());
        let mut extended = wal.clone();
        extended.extend_from_slice(&uncommitted);
        assert_eq!(
            materialize_bytes(database.clone(), Some(&extended))?,
            expected
        );
        // Every sampled header/frame mutation is rejected before SQL sees data.
        for offset in [0, 4, 8, 16, 24] {
            let mut corrupt = wal.clone();
            corrupt[offset] ^= 0x80;
            assert!(materialize_bytes(database.clone(), Some(&corrupt)).is_err());
        }
        let mut torn = wal.clone();
        let mut torn_frame = uncommitted;
        torn_frame[frame_size - 1] ^= 1;
        torn.extend_from_slice(&torn_frame);
        assert_eq!(materialize_bytes(database.clone(), Some(&torn))?, expected);
        for length in [16, 31] {
            assert!(materialize_bytes(database.clone(), Some(&wal[..length])).is_err());
        }
        let mut oversized_page = wal.clone();
        oversized_page[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        let seed = (word(&wal[24..28]), word(&wal[28..32]));
        let sum = checksum(&oversized_page[32..40], little, seed);
        let sum = checksum(&oversized_page[56..32 + frame_size], little, sum);
        oversized_page[48..52].copy_from_slice(&sum.0.to_be_bytes());
        oversized_page[52..56].copy_from_slice(&sum.1.to_be_bytes());
        assert!(materialize_bytes(database.clone(), Some(&oversized_page)).is_err());
        Ok(())
    }
}
