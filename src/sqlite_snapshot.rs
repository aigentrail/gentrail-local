//! Materialize a bounded SQLite main file and committed WAL frames in memory.
const BYTES_MAX: usize = crate::scan::FILE_BYTES_MAX as usize;

pub(crate) fn materialize(mut database: Vec<u8>, wal: Option<&[u8]>) -> Result<Vec<u8>, String> {
    if database.len() < 100 || &database[..16] != b"SQLite format 3\0" {
        return Err("invalid conversation database header".into());
    }
    let page_size = match u16::from_be_bytes([database[16], database[17]]) {
        1 => 65_536,
        value => usize::from(value),
    };
    if !(512..=65_536).contains(&page_size)
        || !page_size.is_power_of_two()
        || database.len() > BYTES_MAX
        || !database.len().is_multiple_of(page_size)
    {
        return Err("invalid conversation database size".into());
    }
    if !matches!((database[18], database[19]), (1, 1) | (2, 2)) {
        return Err("invalid conversation database journal mode".into());
    }
    if let Some(wal) = wal.filter(|bytes| !bytes.is_empty()) {
        if database[18] != 2 {
            return Err("conversation journal does not match database mode".into());
        }
        apply_wal(&mut database, wal, page_size)?;
    }
    // SQLite deserialize cannot open a WAL-mode image. WAL is already applied.
    database[18] = 1;
    database[19] = 1;
    Ok(database)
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

fn apply_wal(database: &mut Vec<u8>, wal: &[u8], page_size: usize) -> Result<(), String> {
    if wal.len() < 32
        || wal.len() > BYTES_MAX
        || word(&wal[4..8]) != 3_007_000
        || word(&wal[8..12]) as usize != page_size
    {
        return Err("invalid conversation journal header".into());
    }
    let little_endian = match word(&wal[..4]) {
        0x377f_0682 => true,
        0x377f_0683 => false,
        _ => return Err("invalid conversation journal header".into()),
    };
    let mut rolling = checksum(&wal[..24], little_endian, (0, 0));
    if rolling != (word(&wal[24..28]), word(&wal[28..32])) {
        return Err("invalid conversation journal checksum".into());
    }
    let frame_size = page_size + 24;
    let mut committed = None;
    for (index, frame) in wal[32..].chunks_exact(frame_size).enumerate() {
        let page = word(&frame[..4]) as usize;
        let pages = word(&frame[4..8]) as usize;
        // SQLite restarts a WAL without truncating old physical frames. Salt
        // or checksum mismatches terminate recovery, preserving prior commits.
        if frame[8..16] != wal[16..24] {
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
        if page > BYTES_MAX / page_size || pages > BYTES_MAX / page_size {
            return Err("conversation journal page limit exceeded".into());
        }
        if pages != 0 {
            committed = Some((index + 1, pages * page_size));
        }
    }
    if let Some((frames, size)) = committed {
        database.resize(size, 0);
        for frame in wal[32..].chunks_exact(frame_size).take(frames) {
            let offset = (word(&frame[..4]) as usize - 1) * page_size;
            // Later commits may truncate pages written by an earlier commit.
            if offset < size {
                database[offset..offset + page_size].copy_from_slice(&frame[24..]);
            }
        }
    }
    // An incomplete final frame or complete uncommitted frames are not replayed.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, MAIN_DB};
    use std::fs;

    // Integration: Read only the active generation of a restarted SQLite WAL.
    #[test]
    fn restarted_wal_ignores_old_generation_tail() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::TempDir::new()?;
        let path = directory.path().join("conversation.db");
        let connection = Connection::open(&path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")?;
        connection.execute_batch(include_str!("../tests/fixtures/agy.sql"))?;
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
        let database = fs::read(&path)?;
        let wal = fs::read(path.with_extension("db-wal"))?;
        let page_size = word(&wal[8..12]) as usize;
        assert!(
            wal[32..]
                .chunks_exact(page_size + 24)
                .any(|frame| frame[8..16] != wal[16..24]),
            "fixture must retain complete old-generation frames"
        );
        let image = materialize(database, Some(&wal))?;
        let mut snapshot = Connection::open_in_memory()?;
        snapshot.deserialize_read_exact(MAIN_DB, image.as_slice(), image.len(), true)?;
        let live: String =
            connection.query_row("SELECT value FROM pressure", [], |row| row.get(0))?;
        let recovered: String =
            snapshot.query_row("SELECT value FROM pressure", [], |row| row.get(0))?;
        assert_eq!(live, recovered);
        assert_eq!(recovered, "after-restart");
        Ok(())
    }

    // Integration: Materialize a serialized SQLite database beyond the old size cap.
    #[test]
    fn large_conversation_uses_the_scanner_file_budget() -> Result<(), Box<dyn std::error::Error>> {
        let mut connection = Connection::open_in_memory()?;
        connection.execute_batch("CREATE TABLE steps(idx INTEGER, step_payload BLOB)")?;
        let mut database = connection.serialize(MAIN_DB)?.to_vec();
        database.resize(65 << 20, 0);
        assert_eq!(materialize(database, None)?.len(), 65 << 20);
        Ok(())
    }

    // Integration: Check SQLite commit visibility and corrupt WAL handling.
    #[test]
    fn committed_wal_snapshot_and_corruption_bounds() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::TempDir::new()?;
        let path = directory.path().join("conversation.db");
        let connection = Connection::open(&path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")?;
        connection.execute_batch(include_str!("../tests/fixtures/agy.sql"))?;
        let database = fs::read(&path)?;
        let wal = fs::read(path.with_extension("db-wal"))?;
        let expected = materialize(database.clone(), Some(&wal))?;
        let mut snapshot = Connection::open_in_memory()?;
        snapshot.deserialize_read_exact(MAIN_DB, expected.as_slice(), expected.len(), true)?;
        let count: u32 = snapshot.query_row("SELECT count(*) FROM steps", [], |row| row.get(0))?;
        assert_eq!(count, 6);
        let mut partial = wal.clone();
        partial.extend_from_slice(&[0; 23]);
        assert_eq!(materialize(database.clone(), Some(&partial))?, expected);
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
        assert_eq!(materialize(database.clone(), Some(&extended))?, expected);
        // Every sampled header/frame mutation is rejected before SQL sees data.
        for offset in [0, 4, 8, 16, 24] {
            let mut corrupt = wal.clone();
            corrupt[offset] ^= 0x80;
            assert!(materialize(database.clone(), Some(&corrupt)).is_err());
        }
        let mut torn = wal.clone();
        let mut torn_frame = uncommitted;
        torn_frame[frame_size - 1] ^= 1;
        torn.extend_from_slice(&torn_frame);
        assert_eq!(materialize(database.clone(), Some(&torn))?, expected);
        for length in [16, 31] {
            assert!(materialize(database.clone(), Some(&wal[..length])).is_err());
        }
        let mut oversized_page = wal.clone();
        oversized_page[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        let seed = (word(&wal[24..28]), word(&wal[28..32]));
        let sum = checksum(&oversized_page[32..40], little, seed);
        let sum = checksum(&oversized_page[56..32 + frame_size], little, sum);
        oversized_page[48..52].copy_from_slice(&sum.0.to_be_bytes());
        oversized_page[52..56].copy_from_slice(&sum.1.to_be_bytes());
        assert!(materialize(database.clone(), Some(&oversized_page)).is_err());
        Ok(())
    }
}
