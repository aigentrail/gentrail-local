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
        let Some(db) = crate::history::open_readonly(home, 8192).map_err(|_| SETTINGS_ERROR)?
        else {
            return Ok(Self::default());
        };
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

    #[hegel::test]
    fn origins_cannot_redirect_text_off_loopback(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let scheme = tc.draw(gs::sampled_from(vec!["http", "https"]));
        let port = tc.draw(gs::integers::<u16>().min_value(1));
        let address = std::net::Ipv4Addr::from(tc.draw(gs::integers::<u32>()));
        let origin = format!("{scheme}://{address}:{port}");
        assert_eq!(Client::endpoint(&origin).is_ok(), address.is_loopback());
        for (host, canonical) in [
            ("localhost", "127.0.0.1"),
            ("[::1]", "[::1]"),
            ("127.0.0.1", "127.0.0.1"),
        ] {
            let origin = format!("{scheme}://{host}:{port}/");
            assert_eq!(
                Client::endpoint(&origin).unwrap(),
                format!("{scheme}://{canonical}:{port}/analyze")
            );
            let suffix = tc.draw(gs::text().max_size(64));
            assert!(Client::endpoint(&format!("{origin}?{suffix}")).is_err());
        }
    }

    // Regression: Reject alternate address spellings and URL parser ambiguities.
    #[test]
    fn reject_ambiguous_and_nonlocal_origins() {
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
    }

    #[hegel::test]
    fn unicode_spans_merge_deterministically_and_remain_masked(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let prefix: String = tc
            .draw(gs::vecs(gs::sampled_from(vec!['é', '東', '🙂', 'e', '\u{301}'])).max_size(32))
            .into_iter()
            .collect();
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
        let length = prefix.chars().count() + 3;
        let text = format!("x{prefix}yz");
        let body = serde_json::json!([
            {"entity_type":"PERSON","start":0,"end":length-1,"score":1},
            {"entity_type":"LOCATION","start":1,"end":length,"score":1}
        ]);
        let merged = pii::merge_findings(
            parse_findings(&text, &serde_json::to_vec(&body).unwrap(), &[]).unwrap(),
        );
        assert_eq!(pii::redact_findings(&text, &merged), "[SECRET]");
    }

    #[hegel::test]
    fn entity_spans_require_valid_character_offsets_and_scores(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let text = tc.draw(gs::text().max_size(32));
        let length = text.chars().count() as i32;
        let offset = || tc.draw(gs::integers::<i32>().min_value(-1).max_value(length + 1));
        let start = offset();
        let end = offset();
        let score = tc.draw(gs::integers::<i16>().min_value(-10).max_value(110));
        let mut entities = serde_json::json!([{
            "entity_type": "PERSON",
            "start": start,
            "end": end,
            "score": f64::from(score) / 100.0,
        }]);
        let mut body = serde_json::to_vec(&entities).unwrap();
        let result = parse_findings(&text, &body, &[]);
        let valid = 0 <= start && start < end && end <= length && (0..=100).contains(&score);
        assert_eq!(result.is_ok(), valid);
        if let Ok(findings) = result {
            let [finding] = findings.as_slice() else {
                panic!("expected one finding")
            };
            let span = &text[finding.start_byte as usize..finding.end_byte as usize];
            assert_eq!(span.chars().count(), (end - start) as usize);
        }
        body.push(b'!');
        assert!(parse_findings(&text, &body, &[]).is_err());
        let key = tc.draw(gs::sampled_from(vec![
            "entity_type",
            "start",
            "end",
            "score",
        ]));
        entities[0].as_object_mut().unwrap().remove(key);
        for invalid in [&entities, &entities[0], &serde_json::Value::Null] {
            let body = serde_json::to_vec(invalid).unwrap();
            assert!(parse_findings(&text, &body, &[]).is_err());
        }
    }

    // Regression: Local and remote findings must not each get a separate budget.
    #[test]
    fn combined_findings_share_one_limit() {
        let body = serde_json::to_vec(&vec![
            serde_json::json!({"entity_type":"PERSON","start":0,"end":1,"score":1});
            pii::FINDINGS_MAX as usize
        ])
        .unwrap();
        let findings = parse_findings("é", &body, &[]).unwrap();
        assert_eq!(findings.len(), pii::FINDINGS_MAX as usize);
        assert!(parse_findings("é", &body, &findings[..1]).is_err());
    }
}
