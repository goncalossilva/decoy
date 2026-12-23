use base64::prelude::*;
use hudsucker::{
    certificate_authority::CertificateAuthority,
    hyper::http::uri::Authority,
    rustls::{
        ConfigBuilder, ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{
            CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer,
            pem::{Error as PemError, PemObject},
        },
        server::{NoServerSessionStorage, ResolvesServerCertUsingSni, WantsServerCert},
        sign::CertifiedKey,
    },
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::{
    collections::VecDeque,
    error::Error,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};

#[derive(Clone)]
pub struct Ca {
    root: Arc<Issuer<'static, KeyPair>>,
    leaves: Arc<Mutex<VecDeque<Leaf>>>,
}

struct Leaf {
    host: String,
    refresh_at: OffsetDateTime,
    config: Arc<ServerConfig>,
}

pub fn load(state: &Path) -> Result<Ca, Box<dyn Error>> {
    match DirBuilder::new().mode(0o700).create(state) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => (),
    }
    let meta = state.symlink_metadata()?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err("state directory must be private (0700)".into());
    }
    let dir = File::open(state)?;
    dir.lock()?;
    let (key, cert) = (state.join("ca.key"), state.join("ca.pem"));
    let exported = read_pem(&cert, false)?;
    let bundle = match read_pem(&key, true)? {
        Some(bundle) => bundle,
        None if exported.is_some() => return Err("missing CA key".into()),
        None => {
            let bundle = generate_root()?;
            // Commit the entire identity before exporting anything clients might trust.
            publish(&dir, &key, &bundle)?;
            bundle
        }
    };
    let pk = PrivateKeyDer::from_pem_slice(&bundle)?;
    let der = match CertificateDer::from_pem_slice(&bundle) {
        Ok(der) => der,
        // A pre-existing split pair is usable only if the two files match.
        Err(PemError::NoItemsFound) => {
            CertificateDer::from_pem_slice(exported.as_deref().ok_or("incomplete CA")?)?
        }
        Err(e) => return Err(e.into()),
    };
    CertifiedKey::from_der(
        vec![der.clone()],
        pk.clone_key(),
        &aws_lc_rs::default_provider(),
    )?
    .keys_match()?;
    let root = Issuer::from_ca_cert_der(&der, KeyPair::try_from(&pk)?)?;
    // Encode only the public DER. Never copy a slice of the private bundle into ca.pem.
    let mut public = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in BASE64_STANDARD.encode(&der).as_bytes().chunks(64) {
        public.push_str(std::str::from_utf8(line)?);
        public.push('\n');
    }
    public.push_str("-----END CERTIFICATE-----\n");
    match exported {
        None => publish(&dir, &cert, public.as_bytes())?,
        Some(pem) if pem != public.as_bytes() => return Err("CA certificate mismatch".into()),
        _ => (),
    }
    Ok(Ca {
        root: Arc::new(root),
        leaves: Arc::default(),
    })
}

fn generate_root() -> Result<Vec<u8>, Box<dyn Error>> {
    let signer = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Decoy local CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    params.not_after = params.not_before + Duration::days(3650);
    let cert = params.self_signed(&signer)?;
    Ok((signer.serialize_pem() + &cert.pem()).into_bytes())
}

fn read_pem(path: &Path, private: bool) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(meta) if !meta.is_file() || private && meta.mode() & 0o077 != 0 => {
            Err("unsafe CA files; ca.key must be private (0600)".into())
        }
        Ok(_) => Ok(Some(fs::read(path)?)),
    }
}

fn publish(dir: &File, path: &Path, pem: &[u8]) -> io::Result<()> {
    // The directory lock excludes other initializers, including during crash recovery.
    let staging = path.with_file_name(".ca.tmp");
    if let Err(e) = fs::remove_file(&staging)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(pem)?;
    file.sync_all()?;
    fs::rename(staging, path)?;
    dir.sync_all()
}

impl CertificateAuthority for Ca {
    async fn gen_server_config(&self, authority: &Authority) -> Arc<ServerConfig> {
        let host = authority.host();
        let now = OffsetDateTime::now_utc();
        let mut leaves = self.leaves.lock().expect("leaf cache poisoned");
        leaves.retain(|leaf| now < leaf.refresh_at);
        if let Some(leaf) = leaves
            .iter()
            .find(|leaf| leaf.host.eq_ignore_ascii_case(host))
        {
            return leaf.config.clone();
        }
        let Ok(config) = self.issue(host, now) else {
            return Arc::new(
                server().with_cert_resolver(Arc::new(ResolvesServerCertUsingSni::new())),
            );
        };
        let config = Arc::new(config);
        if leaves.len() == 64 {
            leaves.pop_front();
        }
        leaves.push_back(Leaf {
            host: host.to_owned(),
            refresh_at: now + Duration::hours(23),
            config: config.clone(),
        });
        config
    }
}

impl Ca {
    fn issue(&self, host: &str, now: OffsetDateTime) -> Result<ServerConfig, Box<dyn Error>> {
        let key = KeyPair::generate()?;
        let name = host.trim_matches(['[', ']']);
        let mut params = CertificateParams::new(vec![name.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(1);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.root)?;
        let pk = PrivatePkcs8KeyDer::from(key.serialize_der());
        let mut config = server().with_single_cert(vec![cert.into()], pk.into())?;
        // Cache certificates, not resumable sessions across ports.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(config)
    }
}

fn server() -> ConfigBuilder<ServerConfig, WantsServerCert> {
    ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("AWS-LC supports TLS 1.2 and 1.3")
        .with_no_client_auth()
}
