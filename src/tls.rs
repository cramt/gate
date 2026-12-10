use crate::{model::*, site::SITE};
use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
use openssl::{
    asn1::Asn1Time,
    pkey::{PKey, Private},
    ssl::NameType,
    stack::Stack,
    x509::{
        store::X509StoreBuilder, verify::X509VerifyParam, X509PurposeId, X509StoreContext, X509,
    },
};
use pingora::{
    listeners::TlsAccept,
    tls::{ext, ssl::SslRef},
};
use std::{
    any::Any,
    collections::HashMap,
    fs,
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};
struct Pair {
    quic: Arc<rustls::sign::CertifiedKey>,
    chain: Vec<X509>,
    key: PKey<Private>,
}
impl Pair {
    fn load(c: &Certificate, names: impl Iterator<Item = Text>) -> Result<Self> {
        let chain = X509::stack_from_pem(&fs::read(c.chain)?)?;
        let leaf = chain.first().context("empty certificate chain")?;
        let key = PKey::private_key_from_pem(&fs::read(c.key)?)?;
        ensure!(
            leaf.public_key()?.public_eq(&key),
            "certificate/key mismatch"
        );
        let mut intermediates = Stack::new()?;
        for cert in chain.iter().skip(1) {
            intermediates.push(cert.clone())?;
        }
        for name in names {
            let mut roots = X509StoreBuilder::new()?;
            if c.roots.is_empty() {
                roots.set_default_paths()?;
            } else {
                for root in X509::stack_from_pem(&fs::read(c.roots)?)? {
                    roots.add_cert(root)?;
                }
            }
            let mut p = X509VerifyParam::new()?;
            p.set_host(name)?;
            p.set_purpose(X509PurposeId::SSL_SERVER)?;
            roots.set_param(&p)?;
            let store = roots.build();
            ensure!(
                X509StoreContext::new()?.init(&store, leaf, &intermediates, |v| v.verify_cert())?,
                "untrusted, expired or incorrect certificate for {name}"
            );
        }
        let quic = rustls::sign::CertifiedKey::from_der(
            chain
                .iter()
                .map(|c| c.to_der().map(Into::into))
                .collect::<std::result::Result<_, _>>()?,
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.private_key_to_pkcs8()?).into(),
            &rustls::crypto::ring::default_provider(),
        )?;
        Ok(Self {
            chain,
            key,
            quic: Arc::new(quic),
        })
    }
}
#[derive(Default)]
pub struct Certificates {
    refresh_lock: std::sync::Mutex<()>,
    pairs: RwLock<HashMap<Text, Arc<Pair>>>,
}
impl Certificates {
    pub fn refresh(&self) -> Result<()> {
        let mut errors = Vec::new();
        let mut changes = Vec::new();
        let _guard = self.refresh_lock.lock().unwrap();
        let mut groups = HashMap::new();
        for h in SITE.hosts {
            if let Some(c) = &h.certificate {
                groups
                    .entry((c.chain, c.key, c.roots))
                    .or_insert_with(Vec::new)
                    .push(h);
            }
        }
        for hosts in groups.values() {
            let names = hosts
                .iter()
                .flat_map(|h| std::iter::once(h.name).chain(h.aliases.iter().copied()));
            match Pair::load(hosts[0].certificate.as_ref().unwrap(), names) {
                Ok(pair) => {
                    let pair = Arc::new(pair);
                    changes.extend(hosts.iter().map(|h| (h.name, pair.clone())));
                }
                Err(e) => errors.push(format!("{}: {e}", hosts[0].name)),
            }
        }
        self.pairs.write().unwrap().extend(changes);
        ensure!(errors.is_empty(), "{}", errors.join(", "));
        Ok(())
    }
    pub fn control(self: &Arc<Self>) -> Result<()> {
        let path = control_path();
        if path.exists() {
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(path)?;
        let cache = self.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut cmd = [0];
                if stream.read_exact(&mut cmd).is_ok() {
                    let msg = match cmd[0] {
                        b'R' => match cache.refresh() {
                            Ok(()) => "ok".into(),
                            Err(e) => format!("error {e}"),
                        },
                        b'S' => format!(
                            "loaded TLS hosts: {:?}",
                            cache.pairs.read().unwrap().keys().collect::<Vec<_>>()
                        ),
                        _ => "error unknown command".into(),
                    };
                    let _ = stream.write_all(msg.as_bytes());
                }
            }
        });
        let cache = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            if let Err(e) = cache.refresh() {
                log::warn!("{e}")
            }
        });
        Ok(())
    }
}
fn control_path() -> PathBuf {
    PathBuf::from(std::env::var_os("RUNTIME_DIRECTORY").unwrap_or_else(|| "/run/gate".into()))
        .join("control.sock")
}
pub fn command(cmd: u8) -> Result<()> {
    let mut c = UnixStream::connect(control_path())?;
    c.set_read_timeout(Some(Duration::from_secs(30)))?;
    c.write_all(&[cmd])?;
    let mut reply = String::new();
    c.read_to_string(&mut reply)?;
    println!("{reply}");
    ensure!(
        !reply.is_empty() && !reply.starts_with("error"),
        "control command failed"
    );
    Ok(())
}
pub struct Handshake(pub Arc<Certificates>, pub Text);
#[async_trait]
impl TlsAccept for Handshake {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let Some(name) = ssl.servername(NameType::HOST_NAME) else {
            return;
        };
        let Some(h) = SITE.hosts.iter().find(|h| {
            h.listeners.contains(&self.1)
                && (h.name.eq_ignore_ascii_case(name)
                    || h.aliases.iter().any(|a| a.eq_ignore_ascii_case(name)))
        }) else {
            return;
        };
        let cache = self.0.pairs.read().unwrap();
        if let Some(p) = cache.get(h.name) {
            let Ok(now) = Asn1Time::days_from_now(0) else {
                return;
            };
            if p.chain
                .iter()
                .any(|x| x.not_after() <= now.as_ref() || x.not_before() > now.as_ref())
            {
                return;
            }
            let mut set = || {
                ext::ssl_use_certificate(ssl, &p.chain[0])?;
                ext::ssl_use_private_key(ssl, &p.key)?;
                for x in p.chain.iter().skip(1) {
                    ext::ssl_add_chain_cert(ssl, x)?;
                }
                Ok::<_, openssl::error::ErrorStack>(())
            };
            if let Err(e) = (set)() {
                log::error!("TLS credential installation: {e}")
            }
        }
    }
    async fn handshake_complete_callback(
        &self,
        ssl: &SslRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        Some(Arc::new(
            ssl.servername(NameType::HOST_NAME)?.to_ascii_lowercase(),
        ))
    }
}

pub struct Resolver(pub Arc<Certificates>, pub Text);
impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate SNI resolver")
    }
}
impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = hello.server_name()?;
        let h = SITE.hosts.iter().find(|h| {
            h.listeners.contains(&self.1)
                && (h.name.eq_ignore_ascii_case(name)
                    || h.aliases.iter().any(|a| a.eq_ignore_ascii_case(name)))
        })?;
        let pairs = self.0.pairs.read().ok()?;
        let p = pairs.get(h.name)?;
        let now = Asn1Time::days_from_now(0).ok()?;
        p.chain
            .iter()
            .all(|x| x.not_before() <= now.as_ref() && x.not_after() > now.as_ref())
            .then(|| p.quic.clone())
    }
}
