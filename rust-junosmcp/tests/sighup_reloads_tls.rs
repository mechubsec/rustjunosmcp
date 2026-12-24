//! SIGHUP serves a renewed listener certificate without a restart. Unix-only.
//!
//! Runs the real binary with no token store and no audit file, so the reload
//! must not depend on either.
#![cfg(all(unix, feature = "tls"))]
#![allow(clippy::unwrap_used)]

use rustls::pki_types::{CertificateDer, ServerName};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

type Issued = rcgen::CertifiedKey<rcgen::KeyPair>;

/// Kills the server on drop, so a failed assertion leaks no process.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_private(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_pair(dir: &Path, issued: &Issued) {
    write_private(&dir.join("cert.pem"), &issued.cert.pem());
    write_private(&dir.join("key.pem"), &issued.signing_key.serialize_pem());
}

/// The certificate a new handshake is given, or `None` while nothing listens.
fn served_certificate(port: u16, trusted: &[&Issued]) -> Option<CertificateDer<'static>> {
    let mut roots = rustls::RootCertStore::empty();
    for issued in trusted {
        roots.add(issued.cert.der().clone()).unwrap();
    }
    // A fresh config per dial, so no handshake resumes an earlier session.
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut tls =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    while tls.is_handshaking() {
        tls.complete_io(&mut stream).ok()?;
    }
    Some(tls.peer_certificates()?[0].clone().into_owned())
}

#[test]
fn sighup_serves_the_renewed_certificate() {
    let issue = || rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let (first, second) = (issue(), issue());
    let dir = tempfile::tempdir().unwrap();
    write_pair(dir.path(), &first);
    let inventory = dir.path().join("devices.json");
    write_private(&inventory, "{}");
    let state_file = dir.path().join("changeset-state.json");

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let server = Server(
        Command::new(env!("CARGO_BIN_EXE_rust-junosmcp"))
            .arg("-f")
            .arg(&inventory)
            .arg("--device-lease-dir")
            .arg(dir.path())
            .arg("--state-file")
            .arg(&state_file)
            .args(["--transport", "streamable-http", "--allow-no-auth"])
            .args(["--host", "127.0.0.1", "--port", &port.to_string()])
            .arg("--tls-cert")
            .arg(dir.path().join("cert.pem"))
            .arg("--tls-key")
            .arg(dir.path().join("key.pem"))
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let wait_for = |expected: &Issued| {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let served = served_certificate(port, &[&first, &second]);
            if served.as_ref() == Some(expected.cert.der()) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "expected certificate never served; last handshake succeeded: {}",
                served.is_some()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    wait_for(&first);
    write_pair(dir.path(), &second);
    assert_eq!(
        served_certificate(port, &[&first, &second]).as_ref(),
        Some(first.cert.der()),
        "replacing the files alone must change nothing"
    );
    let status = Command::new("kill")
        .args(["-HUP", &server.0.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    wait_for(&second);
}
