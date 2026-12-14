//! The certificates an HTTPS forge presents, read without trusting them:
//! to offer one to pin when git refuses the forge's certificate. Only a
//! self-signed authority (`CA:TRUE`) can be pinned: git's TLS takes nothing
//! else as an authority; otherwise the page asks for the authority itself.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Accepts any certificate, keeping those presented (nothing is sent over
/// the connection: it is closed after the handshake)
#[derive(Debug)]
struct Recorder {
    seen: Mutex<Vec<CertificateDer<'static>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(&self, end: &CertificateDer<'_>, others: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.clear();
            seen.push(end.clone().into_owned());
            seen.extend(others.iter().map(|c| c.clone().into_owned()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// An authority to pin
#[derive(Clone, Debug)]
pub struct Candidate {
    pub pem: String,
    /// SHA-256 of the certificate, as browsers show it
    pub fingerprint: String,
    pub subject: String,
}

/// The certificates presented by `host:port` (blocking: run apart)
pub fn presented(host: &str, port: u16) -> Result<Vec<Vec<u8>>, String> {
    presented_within(host, port, Duration::from_secs(15))
}

fn presented_within(host: &str, port: u16, limit: Duration) -> Result<Vec<Vec<u8>>, String> {
    use std::net::ToSocketAddrs as _;
    // Only read, never trusted: post-quantum key exchange (aws-lc) is not needed here
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let recorder = Arc::new(Recorder { seen: Mutex::new(Vec::new()), provider: provider.clone() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|_| "nom d'hôte invalide".to_string())?;
    // The whole exchange within the limit, however slowly the server answers;
    // each address in turn (an IPv6 one may not be reachable from here)
    let end = std::time::Instant::now() + limit;
    let left = || end.saturating_duration_since(std::time::Instant::now());
    let mut last = format!("{host} : adresse introuvable");
    let mut tcp = None;
    for addr in (host, port).to_socket_addrs().map_err(|e| format!("{host} : {e}"))? {
        let rem = left();
        if rem.is_zero() {
            last = "délai dépassé".into();
            break;
        }
        match std::net::TcpStream::connect_timeout(&addr, rem.min(Duration::from_secs(5))) {
            Ok(t) => {
                tcp = Some(t);
                break;
            }
            Err(e) => last = format!("connexion impossible : {e}"),
        }
    }
    let mut tcp = tcp.ok_or(last)?;
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        let left = left();
        if left.is_zero() {
            return Err("échange TLS trop lent".into());
        }
        tcp.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        tcp.set_write_timeout(Some(left)).map_err(|e| e.to_string())?;
        conn.complete_io(&mut tcp).map_err(|e| format!("échange TLS interrompu : {e}"))?;
    }
    let seen = recorder.seen.lock().map_err(|_| "certificats illisibles".to_string())?;
    Ok(seen.iter().map(|c| c.to_vec()).collect())
}

/// The self-signed authority among the certificates presented, if any
pub fn authority(chain: &[Vec<u8>]) -> Option<Candidate> {
    chain.iter().find_map(|der| {
        let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
        let ca = cert.basic_constraints().ok().flatten().is_some_and(|b| b.value.ca);
        (ca && cert.subject().as_raw() == cert.issuer().as_raw()).then(|| Candidate { pem: pem(der), fingerprint: fingerprint(der), subject: cert.subject().to_string() })
    })
}

/// SHA-256 of a certificate: `AB:CD:…`
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out += &String::from_utf8_lossy(chunk);
        out.push('\n');
    }
    out + "-----END CERTIFICATE-----\n"
}

/// Certificates in a PEM text, checked (an authority pasted in the page)
pub fn pem_ok(text: &str) -> bool {
    let mut any = false;
    for p in x509_parser::pem::Pem::iter_from_buffer(text.as_bytes()) {
        match p {
            Ok(p) if p.label == "CERTIFICATE" && p.parse_x509().is_ok() => any = true,
            _ => return false,
        }
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_and_pem() {
        assert_eq!(fingerprint(b"x"), "2D:71:16:42:B7:26:B0:44:01:62:7C:A9:FB:AC:32:F5:C8:53:0F:B1:90:3C:C4:DB:02:25:87:17:92:1A:48:81");
        assert!(!pem_ok("") && !pem_ok("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"));
        assert!(authority(&[b"not a certificate".to_vec()]).is_none());
    }

    fn der(pem: &str) -> Vec<u8> {
        x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap().1.contents
    }

    /// Test certificates only (made for these tests, their keys thrown away)
    const CA: &str = include_str!("testdata/ca.pem");
    const LEAF: &str = include_str!("testdata/leaf.pem");
    const SELF_SIGNED: &str = include_str!("testdata/self.pem");

    #[test]
    fn only_a_self_signed_authority() {
        let c = authority(&[der(LEAF), der(CA)]).unwrap();
        assert_eq!(c.fingerprint, "50:9E:50:7B:79:62:B3:9B:E9:E8:C2:E0:6E:2D:54:3B:BA:0B:DF:FD:40:9A:A4:9E:51:E2:AF:6F:A7:BD:27:48");
        assert!(c.subject.contains("Test CA") && pem_ok(&c.pem) && der(&c.pem) == der(CA));
        assert!(authority(&[der(LEAF)]).is_none() && authority(&[der(SELF_SIGNED)]).is_none());
        assert!(pem_ok(CA) && pem_ok(&format!("{LEAF}{CA}")));
    }

    /// A forge whose certificate no system trusts: read all the same (over
    /// IPv6 too, where this machine has it)
    #[test]
    fn read_from_a_server() {
        serve_and_read("127.0.0.1");
        if std::net::TcpListener::bind("[::1]:0").is_ok() {
            serve_and_read("::1");
        }
    }

    fn serve_and_read(host: &str) {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        // A key made for this test only
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(include_bytes!("testdata/leaf-test-only.key.der").to_vec().into());
        let cfg = rustls::ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(vec![der(LEAF).into(), der(CA).into()], key).unwrap();
        let listener = std::net::TcpListener::bind((host, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    break;
                }
            }
        });
        let chain = presented(host, port).unwrap();
        assert_eq!(chain, [der(LEAF), der(CA)]);
        // A server that never answers: given up
        let mute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = mute.local_addr().unwrap().port();
        let started = std::time::Instant::now();
        assert!(presented_within("127.0.0.1", port, Duration::from_millis(300)).is_err() && started.elapsed() < Duration::from_secs(5));
        drop(mute);
        assert!(authority(&chain).is_some());
        assert!(presented("127.0.0.1", 1).is_err());
    }
}
