#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn invoke(arguments: &[&str], input: &[u8], proxy: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gentrail"))
        .args(arguments)
        .env_clear()
        .env("PATH", "")
        .env("HTTP_PROXY", proxy)
        .env("HTTPS_PROXY", proxy)
        .env("ALL_PROXY", proxy)
        .env("http_proxy", proxy)
        .env("https_proxy", proxy)
        .env("all_proxy", proxy)
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env("PRESIDIO_URL", proxy)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        // A parser/size error may close stdin before this synthetic input ends.
        if let Err(error) = stdin.write_all(input) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
    }
    child.wait_with_output().unwrap()
}

fn assert_no_connection(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn exchange(command: &str, input: &str, response: String, file: bool) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "mock did not receive a request");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("mock accept failed: {error}"),
            }
        };
        // macOS inherits the listener’s nonblocking mode on accept.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 16 * 1024);
            let mut byte = [0];
            reader.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
        }
        let header = String::from_utf8(header).unwrap();
        assert!(header.starts_with("POST /analyze HTTP/1.1\r\n"));
        assert!(
            header
                .to_ascii_lowercase()
                .contains("content-type: application/json\r\n")
        );
        let count: usize = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().unwrap())
            })
            .expect("bounded request has Content-Length");
        assert!(count <= 6 * (1 << 20) + 1024);
        let mut body = vec![0; count];
        reader.read_exact(&mut body).unwrap();
        if let Err(error) = reader.get_mut().write_all(response.as_bytes()) {
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ));
        }
        // A fresh client must send once, even after an error or redirect.
        assert_no_connection(&listener);
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()
    });
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private input.txt");
    let result = if file {
        std::fs::write(&path, input).unwrap();
        let result = invoke(
            &[
                command,
                path.to_str().unwrap(),
                &format!("--presidio-url={url}"),
            ],
            b"",
            &proxy_url,
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), input);
        result
    } else {
        invoke(
            &[command, "--presidio-url", &url, "-"],
            input.as_bytes(),
            &proxy_url,
        )
    };
    assert_eq!(
        server.join().unwrap(),
        serde_json::json!({"text": input, "language": "en"})
    );
    assert_no_connection(&proxy);
    result
}

fn response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn explicit_analysis_merges_ner_with_rust_without_disclosing_values() {
    let text = "🙂 Alice lives in Paris. a@example.com SSN １２３４５６７８９, 4111 1111 1111 1111 | phone 555-123-4567 | IBAN DE89370400440532013000";
    let entity = |kind: &str, token: &str| {
        let start_byte = text.find(token).unwrap();
        let start = text[..start_byte].chars().count();
        serde_json::json!({"entity_type":kind,"start":start,"end":start+token.chars().count(),"score":0.91,
            "analysis_explanation":{"text":"private response canary"}})
    };
    let body = serde_json::to_string(&vec![
        entity("PERSON", "Alice"),
        entity("LOCATION", "Paris"),
        entity("EMAIL_ADDRESS", "a@example.com"),
        entity("PERSON", "Alice"),
        entity("PERSON", "555-123-4567"),
        entity("IBAN_CODE", "DE89370400440532013000"),
    ])
    .unwrap();
    let detected = exchange("pii", text, response(&body), true);
    assert!(detected.status.success(), "{:?}", detected);
    assert!(detected.stderr.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&detected.stdout).unwrap();
    assert_eq!(json["detected"], true);
    assert_eq!(json["findings"].as_array().unwrap().len(), 7);
    for (finding, (kind, token)) in json["findings"].as_array().unwrap().iter().zip([
        ("person", "Alice"),
        ("location", "Paris"),
        ("email", "a@example.com"),
        ("ssn", "１２３４５６７８９"),
        ("credit_card", "4111 1111 1111 1111"),
        ("phone", "555-123-4567"),
        ("iban", "DE89370400440532013000"),
    ]) {
        let start = text.find(token).unwrap();
        assert_eq!(
            *finding,
            serde_json::json!({"kind":kind,"start_byte":start,"end_byte":start+token.len()})
        );
    }
    let masked = exchange("redact", text, response(&body), false);
    assert!(masked.status.success());
    assert!(masked.stderr.is_empty());
    assert_eq!(
        String::from_utf8(masked.stdout).unwrap(),
        "🙂 [PERSON] lives in [LOCATION]. [EMAIL] SSN [SSN], [CREDIT_CARD] | phone [PHONE] | IBAN [IBAN]"
    );
    for canary in ["Alice", "Paris", "a@example.com", "private response canary"] {
        assert!(!String::from_utf8_lossy(&detected.stdout).contains(canary));
    }
    // Presidio misses must not erase a deterministic finding.
    let result = exchange("redact", "a@example.com", response("[]"), false);
    assert_eq!(result.stdout, b"[EMAIL]");
}

#[test]
fn offline_is_default_and_opt_in_does_not_escape_pii_commands() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    for command in ["pii", "redact"] {
        let result = invoke(&[command], b"Alice a@example.com", &url);
        assert!(result.status.success());
        assert!(!result.stdout.is_empty());
        assert_no_connection(&listener);
        let result = invoke(
            &[command, "--presidio-url", &url],
            &vec![b'x'; (1 << 20) + 1],
            &url,
        );
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert_no_connection(&listener);
    }
    for arguments in [
        vec!["pii", "--presidio-url"],
        vec!["pii", "--presidio-url", &url, "--presidio-url", &url],
        vec!["pii", "-", "-"],
        vec!["redact", "--presidio-url="],
        vec!["scan", "--presidio-url", &url],
        vec!["status", "--presidio-url", &url],
        vec!["hooks", "status", "--presidio-url", &url],
        vec!["tui", "--presidio-url", &url],
    ] {
        let result = invoke(&arguments, b"", &url);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert_no_connection(&listener);
    }
}

#[test]
fn malformed_failed_and_oversized_responses_produce_no_partial_output() {
    let oversized = " ".repeat((1 << 20) + 1);
    for command in ["pii", "redact"] {
        for response in [
            response("private response canary"),
            response(r#"[{"entity_type":"PERSON","start":0,"end":99,"score":1}]"#),
            response(&oversized),
            "HTTP/1.1 503 Unavailable\r\nContent-Length: 23\r\n\r\nprivate response canary".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n[]".into(),
        ] {
            let result = exchange(command, "Alice a@example.com", response, false);
            assert_eq!(result.status.code(), Some(2));
            assert!(result.stdout.is_empty());
            let error = String::from_utf8(result.stderr).unwrap();
            assert!(!error.contains("private response canary"));
            assert!(!error.contains("Alice"));
            assert!(!error.contains("a@example.com"));
        }
    }
}

#[test]
fn redirects_are_not_followed_even_to_another_loopback_server() {
    let destination = TcpListener::bind("127.0.0.1:0").unwrap();
    let response = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/receive\r\nContent-Length: 0\r\n\r\n",
        destination.local_addr().unwrap()
    );
    let result = exchange("redact", "Alice a@example.com", response, false);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_no_connection(&destination);
}
