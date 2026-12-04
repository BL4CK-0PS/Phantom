//! The real ureq transport against local sockets only (no MISP, no internet):
//! connection refused, a server that never answers, and CA-file errors.

use phantom_misp::config::ApiKey;
use phantom_misp::*;
use std::net::TcpListener;
use std::time::{Duration, Instant};

fn cfg(port: u16) -> MispConfig {
    let mut c = MispConfig::new(
        &format!("https://127.0.0.1:{port}"),
        ApiKey::new("k").expect("test value"),
    )
    .expect("test value");
    c.timeout = Duration::from_secs(1);
    c
}

#[test]
fn connection_refused_is_a_transport_error() {
    // Bind then drop to get a port with nothing listening.
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("test value")
        .local_addr()
        .expect("test value")
        .port();
    let c = cfg(port);
    let client = MispClient::new(c.clone(), UreqTransport::new(&c).expect("test value"));
    let e = client
        .lookup(&Indicator::infer("198.51.100.7").expect("test value"))
        .expect_err("test value");
    assert!(
        matches!(e, MispError::Transport(TransportError::Connect(_))),
        "{e:?}"
    );
}

#[test]
fn silent_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("test value");
    let port = listener.local_addr().expect("test value").port();
    let _hold = std::thread::spawn(move || {
        // Accept and never reply (not even to the TLS handshake).
        let conn = listener.accept();
        std::thread::sleep(Duration::from_secs(5));
        drop(conn);
    });
    let c = cfg(port);
    let client = MispClient::new(c.clone(), UreqTransport::new(&c).expect("test value"));
    let start = Instant::now();
    let e = client
        .lookup(&Indicator::infer("198.51.100.7").expect("test value"))
        .expect_err("test value");
    assert_eq!(e, MispError::Timeout, "{e:?}");
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "timeout was not enforced"
    );
}

#[test]
fn ca_file_errors_are_reported() {
    let mut c = cfg(443);
    c.ca_cert = Some("/nonexistent/ca.pem".into());
    assert!(
        UreqTransport::new(&c)
            .err()
            .expect("test value")
            .contains("cannot read CA file")
    );

    let empty = std::env::temp_dir().join(format!("phantom-misp-empty-{}.pem", std::process::id()));
    std::fs::write(&empty, "not a certificate\n").expect("test value");
    c.ca_cert = Some(empty.clone());
    assert!(
        UreqTransport::new(&c)
            .err()
            .expect("test value")
            .contains("no certificate")
    );
    std::fs::remove_file(empty).expect("test value");
}
