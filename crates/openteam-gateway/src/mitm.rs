use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::error::Error;
use std::path::Path;
use std::sync::{Arc, Mutex};

type BoxError = Box<dyn Error + Send + Sync>;

const CA_CERT_FILE: &str = "ca-cert.pem";
const CA_KEY_FILE: &str = "ca-key.pem";

/// Loads a previously generated CA from `dir`, or creates and persists a new one.
pub fn load_or_create_ca(dir: &Path) -> Result<(Certificate, KeyPair), BoxError> {
    std::fs::create_dir_all(dir)?;
    let cert_path = dir.join(CA_CERT_FILE);
    let key_path = dir.join(CA_KEY_FILE);

    if cert_path.exists() && key_path.exists() {
        let cert_pem = std::fs::read_to_string(&cert_path)?;
        let key_pem = std::fs::read_to_string(&key_path)?;
        let key_pair = KeyPair::from_pem(&key_pem)?;
        let params = CertificateParams::from_ca_cert_pem(&cert_pem)?;
        let cert = params.self_signed(&key_pair)?;
        Ok((cert, key_pair))
    } else {
        let key_pair = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "OpenTeam Gateway MITM CA");
        params.distinguished_name = dn;
        let cert = params.self_signed(&key_pair)?;

        std::fs::write(&cert_path, cert.pem())?;
        std::fs::write(&key_path, key_pair.serialize_pem())?;
        println!(
            "Generated new MITM CA cert at {} — trust it on clients you want to intercept \
             (e.g. `curl --cacert {}`)",
            cert_path.display(),
            cert_path.display()
        );

        Ok((cert, key_pair))
    }
}

/// Dynamically issues and caches a leaf certificate per SNI hostname, signed by our CA.
pub struct MitmCertResolver {
    ca_cert: Certificate,
    ca_key: KeyPair,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl MitmCertResolver {
    pub fn new(ca_cert: Certificate, ca_key: KeyPair) -> Self {
        Self {
            ca_cert,
            ca_key,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn issue_cert(&self, host: &str) -> Result<Arc<CertifiedKey>, BoxError> {
        let leaf_key = KeyPair::generate()?;
        let params = CertificateParams::new(vec![host.to_string()])?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;

        let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)?;

        Ok(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
    }
}

impl std::fmt::Debug for MitmCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmCertResolver").finish()
    }
}

impl ResolvesServerCert for MitmCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello.server_name()?.to_string();

        if let Some(cached) = self.cache.lock().unwrap().get(&host) {
            return Some(cached.clone());
        }

        let certified_key = self.issue_cert(&host).ok()?;
        self.cache
            .lock()
            .unwrap()
            .insert(host, certified_key.clone());
        Some(certified_key)
    }
}
