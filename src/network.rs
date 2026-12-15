use std::time::Duration;

pub(crate) fn validate_endpoint(value: &str) -> Result<(), String> {
    if value.len() > 4096
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
        || value.contains(['?', '#', '@'])
    {
        return Err("use an HTTPS endpoint without credentials, query or fragment".into());
    }
    let uri: ureq::http::Uri = value.parse().map_err(|_| "invalid HTTPS endpoint")?;
    if uri.scheme_str() != Some("https") || uri.host().is_none_or(str::is_empty) {
        return Err("use an explicit HTTPS endpoint".into());
    }
    Ok(())
}

fn client(redirects: u32) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(redirects)
        .max_response_header_size(16 * 1024)
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent(concat!("gentrail-local/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

// Only the explicit update command calls this. GitHub release assets redirect
// to HTTPS asset storage. No credentials or local scan content accompany GETs.
pub(crate) fn get(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    validate_endpoint(url)?;
    let mut response = client(5)
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|_| "release download failed")?;
    if !response.status().is_success() {
        return Err("release download returned an unsuccessful status".into());
    }
    response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|_| "release response failed or exceeded its size limit".into())
}

// A fresh agent has no stale pooled connection to replay. Mutation redirects
// are disabled, and neither credentials nor response bodies are retained.
pub(crate) fn post(endpoint: &str, payload: &[u8]) -> Result<(), String> {
    validate_endpoint(endpoint)?;
    let response = client(0)
        .post(endpoint)
        .header("Content-Type", "application/json")
        .send(payload)
        .map_err(|_| "summary upload failed. No automatic retry was performed")?;
    if !response.status().is_success() {
        return Err("summary receiver refused the request. Nothing was retried".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_cannot_smuggle_credentials_or_downgrade_tls() {
        for endpoint in [
            "http://localhost/upload",
            "file:///tmp/summary",
            "https://user:password@example.com/upload",
            "https://example.com/upload?token=secret",
            "https://example.com/upload#secret",
            "https://example.com/\nheader",
            "https:///",
            "https://example.com/has space",
        ] {
            assert!(validate_endpoint(endpoint).is_err(), "{endpoint:?}");
        }
        assert!(validate_endpoint("https://example.com/api/report").is_ok());
        assert!(validate_endpoint("https://127.0.0.1:8443/report").is_ok());
    }
}
