//! Opt-in bridge to a trusted loopback Presidio analyzer.
use rusqlite::{Connection, OptionalExtension};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use crate::pii::{self, Finding, Kind};

const RESPONSE_BYTES_MAX: u64 = 1 << 20;

const SETTINGS_ERROR: &str = "Cannot read Presidio settings. Check your local history.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub origin: String,
    pub scans: bool,
    pub text_checks: bool,
    pub hooks: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            origin: "http://127.0.0.1:5002".into(),
            scans: false,
            text_checks: false,
            hooks: false,
        }
    }
}

impl Settings {
    pub fn load(db: &Connection) -> Result<Self, String> {
        let settings = db
            .query_row(
                "SELECT origin,scans,text_checks,hooks FROM local_presidio WHERE id=1",
                [],
                |row| {
                    Ok(Self {
                        origin: row.get(0)?,
                        scans: row.get(1)?,
                        text_checks: row.get(2)?,
                        hooks: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(|_| SETTINGS_ERROR)?
            .unwrap_or_default();
        Client::endpoint(&settings.origin)?;
        Ok(settings)
    }

    pub fn save(&self, tx: &rusqlite::Transaction<'_>) -> Result<(), String> {
        Client::endpoint(&self.origin)?;
        let previous = Self::load(tx)?;
        if previous == *self {
            return Ok(());
        }
        if previous.scan_origin() != self.scan_origin() {
            crate::recommendation_state::invalidate_reports(tx)?;
            tx.execute("UPDATE sessions SET fingerprint=''", [])
                .map_err(|_| SETTINGS_ERROR)?;
        }
        tx.execute("INSERT OR REPLACE INTO local_presidio(id,origin,scans,text_checks,hooks) VALUES(1,?,?,?,?)",
            rusqlite::params![self.origin, self.scans, self.text_checks, self.hooks]).map_err(|_| SETTINGS_ERROR)?;
        Ok(())
    }

    pub fn scan_origin(&self) -> Option<&str> {
        self.scans.then_some(&self.origin)
    }

    // Hook and text commands must not create history or wait for a scan's writer lock.
    #[cfg(unix)]
    pub fn read(home: &Path) -> Result<Self, String> {
        use rusqlite::OpenFlags;
        use std::os::unix::fs::MetadataExt;
        if !home.is_absolute() {
            return Err(SETTINGS_ERROR.into());
        }
        let home = home.canonicalize().map_err(|_| SETTINGS_ERROR)?;
        let directory = home.join(".gentrail");
        let path = directory.join("history.db");
        let owner = home.metadata().map_err(|_| SETTINGS_ERROR)?.uid();
        for entry in [&directory, &path] {
            let metadata = match entry.symlink_metadata() {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Self::default());
                }
                Err(_) => return Err(SETTINGS_ERROR.into()),
            };
            if metadata.uid() != owner
                || metadata.mode() & 0o077 != 0
                || (if entry == &directory {
                    !metadata.is_dir()
                } else {
                    !metadata.is_file() || metadata.nlink() != 1
                })
            {
                return Err(SETTINGS_ERROR.into());
            }
        }
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| SETTINGS_ERROR)?;
        db.busy_timeout(Duration::from_millis(20))
            .map_err(|_| SETTINGS_ERROR)?;
        db.execute_batch("PRAGMA trusted_schema=OFF")
            .map_err(|_| SETTINGS_ERROR)?;
        db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 8192)
            .map_err(|_| SETTINGS_ERROR)?;
        let application: u32 = db
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .map_err(|_| SETTINGS_ERROR)?;
        if application != 0x47545248 {
            return Err(SETTINGS_ERROR.into());
        }
        let present: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='local_presidio')", [], |row| row.get(0)).map_err(|_| SETTINGS_ERROR)?;
        if !present {
            return Ok(Self::default());
        }
        Self::load(&db)
    }

    #[cfg(not(unix))]
    pub fn read(_home: &Path) -> Result<Self, String> {
        Ok(Self::default())
    }
}

#[derive(Clone)]
pub struct Client {
    endpoint: String,
    agent: ureq::Agent,
}

impl Client {
    /// Accept an HTTP(S) loopback origin only. No DNS, proxies, or redirects.
    pub fn new(url: &str) -> Result<Self, String> {
        Self::with_timeout(url, Duration::from_secs(30))
    }

    pub fn for_text(home: &Path) -> Result<Option<Self>, String> {
        let settings = Settings::read(home)?;
        settings
            .text_checks
            .then(|| Self::new(&settings.origin))
            .transpose()
    }

    fn endpoint(url: &str) -> Result<String, String> {
        let invalid = "Presidio URL must be an HTTP(S) loopback origin without credentials, path, query or fragment";
        if url.len() > 4096
            || !url.bytes().all(|byte| byte.is_ascii_graphic())
            || url.contains(['@', '?', '#', '\\', '%'])
        {
            return Err(invalid.into());
        }
        let uri: ureq::http::Uri = url.parse().map_err(|_| invalid)?;
        let scheme = uri.scheme_str().ok_or(invalid)?;
        if !matches!(scheme, "http" | "https") || !matches!(uri.path(), "" | "/") {
            return Err(invalid.into());
        }
        let host = uri.host().ok_or(invalid)?;
        // Normalize localhost instead of trusting a resolver or hosts-file entry.
        let address: IpAddr = if host.eq_ignore_ascii_case("localhost") {
            IpAddr::from([127, 0, 0, 1])
        } else {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .parse()
                .map_err(|_| invalid)?
        };
        if !address.is_loopback() {
            return Err(invalid.into());
        }
        let authority = uri.authority().ok_or(invalid)?.as_str();
        let port = if authority == host {
            if scheme == "https" { 443 } else { 80 }
        } else {
            authority
                .strip_prefix(host)
                .and_then(|suffix| suffix.strip_prefix(':'))
                .ok_or(invalid)?
                .parse::<u16>()
                .map_err(|_| invalid)?
        };
        if port == 0 {
            return Err(invalid.into());
        }
        let authority = match address {
            IpAddr::V4(address) => format!("{address}:{port}"),
            IpAddr::V6(address) => format!("[{address}]:{port}"),
        };
        Ok(format!("{scheme}://{authority}/analyze"))
    }

    pub(crate) fn with_timeout(url: &str, timeout: Duration) -> Result<Self, String> {
        let endpoint = Self::endpoint(url)?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .max_response_header_size(16 * 1024)
            .timeout_global(Some(timeout))
            .build()
            .into();
        Ok(Self { endpoint, agent })
    }

    pub fn detect(&self, text: &str) -> Result<Vec<Finding>, String> {
        let mut findings = pii::detect(text)?;
        let payload = serde_json::to_vec(&serde_json::json!({"text": text, "language": "en"}))
            .map_err(|_| "cannot encode Presidio request")?;
        let mut response = self
            .agent
            .post(&self.endpoint)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .send(&payload)
            .map_err(|_| "Presidio analysis failed. No result was produced")?;
        if !response.status().is_success() {
            return Err("Presidio returned an unsuccessful status".into());
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(RESPONSE_BYTES_MAX)
            .read_to_vec()
            .map_err(|_| "Presidio response failed or exceeded one MiB")?;
        findings.extend(parse_findings(text, &body, &findings)?);
        Ok(pii::merge_findings(findings))
    }

    pub fn redact(&self, text: &str) -> Result<String, String> {
        let findings = self.detect(text)?;
        pii::redact(&pii::redact_findings(text, &findings))
    }
}

#[derive(serde::Deserialize)]
struct Entity {
    entity_type: EntityType,
    start: u32,
    end: u32,
    score: f64,
}

#[derive(serde::Deserialize)]
enum EntityType {
    #[serde(rename = "PERSON")]
    Person,
    #[serde(rename = "LOCATION")]
    Location,
    #[serde(rename = "PHONE_NUMBER")]
    Phone,
    #[serde(rename = "DATE_TIME")]
    DateTime,
    #[serde(rename = "ORGANIZATION")]
    Organization,
    #[serde(rename = "EMAIL_ADDRESS")]
    Email,
    #[serde(rename = "US_SSN")]
    Ssn,
    #[serde(rename = "CREDIT_CARD")]
    CreditCard,
    #[serde(other)]
    Other,
}

fn parse_findings(text: &str, body: &[u8], local: &[Finding]) -> Result<Vec<Finding>, String> {
    let entities: Vec<Entity> =
        serde_json::from_slice(body).map_err(|_| "invalid Presidio analysis response")?;
    if entities.len() + local.len() > pii::FINDINGS_MAX as usize {
        return Err("combined PII analysis limit exceeded".into());
    }
    // Presidio offsets are Python Unicode code points, not UTF-8 bytes or UTF-16.
    let boundaries: Vec<usize> = text
        .char_indices()
        .map(|(index, _)| index)
        .chain(std::iter::once(text.len()))
        .collect();
    let mut findings = Vec::with_capacity(entities.len());
    for entity in entities {
        if entity.start >= entity.end
            || entity.end as usize >= boundaries.len()
            || !entity.score.is_finite()
            || !(0.0..=1.0).contains(&entity.score)
        {
            return Err("invalid Presidio entity span or score".into());
        }
        let start_byte = boundaries[entity.start as usize] as u32;
        let end_byte = boundaries[entity.end as usize] as u32;
        // Never reinterpret the content of an already masked token as raw PII.
        if local.iter().any(|finding| {
            finding.kind == Kind::Placeholder
                && finding.start_byte <= start_byte
                && end_byte <= finding.end_byte
        }) {
            continue;
        }
        let kind = match entity.entity_type {
            EntityType::Person => Kind::Person,
            EntityType::Location => Kind::Location,
            EntityType::Phone => Kind::Phone,
            EntityType::DateTime => Kind::DateTime,
            EntityType::Organization => Kind::Organization,
            EntityType::Email => Kind::Email,
            EntityType::Ssn => Kind::Ssn,
            EntityType::CreditCard => Kind::CreditCard,
            EntityType::Other => Kind::Entity,
        };
        findings.push(Finding {
            kind,
            start_byte,
            end_byte,
        });
    }
    Ok(findings)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn origins_cannot_redirect_text_off_loopback() {
        for url in [
            "http://example.com",
            "http://127.0.0.1.example.com",
            "http://10.0.0.1",
            "http://0.0.0.0",
            "http://[::]",
            "http://[::ffff:127.0.0.1]",
            "http://127.1",
            "http://2130706433",
            "file:///tmp",
            "//127.0.0.1",
            "http://user@localhost",
            "http://localhost?secret",
            "http://localhost/#secret",
            "http://localhost/analyze",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost/\r\nheader",
            "http://local%68ost",
            "http://localhost\\@example.com",
        ] {
            assert!(Client::new(url).is_err(), "{url:?}");
        }
        assert_eq!(
            Client::new("http://localhost:5001/").unwrap().endpoint,
            "http://127.0.0.1:5001/analyze"
        );
        assert_eq!(
            Client::new("https://[::1]:5001").unwrap().endpoint,
            "https://[::1]:5001/analyze"
        );
    }

    #[test]
    fn unicode_spans_merge_deterministically_and_remain_masked() {
        // Explore byte widths, response permutations, exact ties and overlaps.
        for prefix in ["", "é", "東京", "🙂", "e\u{301}"] {
            let text = format!("{prefix}Alice a@example.com [PERSON]");
            let offset = prefix.chars().count();
            let local = pii::detect(&text).unwrap();
            let mut entities = vec![
                serde_json::json!({"entity_type":"PERSON","start":offset,"end":offset+5,"score":0.9}),
                serde_json::json!({"entity_type":"PERSON","start":offset,"end":offset+5,"score":0.8}),
                serde_json::json!({"entity_type":"EMAIL_ADDRESS","start":offset+6,"end":offset+19,"score":1}),
                serde_json::json!({"entity_type":"PERSON","start":offset+21,"end":offset+27,"score":1}),
            ];
            let mut previous = None;
            for _ in 0..entities.len() {
                entities.rotate_left(1);
                let mut combined = local.clone();
                combined.extend(
                    parse_findings(&text, &serde_json::to_vec(&entities).unwrap(), &local).unwrap(),
                );
                let merged = pii::merge_findings(combined);
                assert_eq!(merged.len(), 3);
                assert!(
                    merged
                        .windows(2)
                        .all(|pair| pair[0].end_byte <= pair[1].start_byte)
                );
                let redacted = pii::redact_findings(&text, &merged);
                assert_eq!(redacted, format!("{prefix}[PERSON] [EMAIL] [PERSON]"));
                assert_eq!(pii::redact(&redacted).unwrap(), redacted);
                if let Some(previous) = &previous {
                    assert_eq!(&merged, previous);
                }
                previous = Some(merged);
            }
        }
        let text = "Alice in Paris";
        let body = br#"[{"entity_type":"PERSON","start":0,"end":8,"score":1},{"entity_type":"LOCATION","start":6,"end":14,"score":1}]"#;
        let merged = pii::merge_findings(parse_findings(text, body, &[]).unwrap());
        assert_eq!(pii::redact_findings(text, &merged), "[SECRET]");
    }

    #[test]
    fn invalid_results_fail_closed() {
        for body in [
            "{}",
            "null",
            "[] trailing",
            "[{\"entity_type\":\"PERSON\",\"start\":0,\"end\":1}]",
            r#"[{"entity_type":"PERSON","start":0,"end":99,"score":1}]"#,
            r#"[{"entity_type":"PERSON","start":1,"end":1,"score":1}]"#,
            r#"[{"entity_type":"PERSON","start":-1,"end":1,"score":1}]"#,
            r#"[{"entity_type":"PERSON","start":0,"end":1,"score":1.01}]"#,
        ] {
            assert!(parse_findings("é", body.as_bytes(), &[]).is_err(), "{body}");
        }
        let body = serde_json::to_vec(&vec![
            serde_json::json!({"entity_type":"PERSON","start":0,"end":1,"score":1});
            4097
        ])
        .unwrap();
        assert!(parse_findings("é", &body, &[]).is_err());
    }
}
