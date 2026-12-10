use crate::{model::*, site::SITE};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openidconnect::{
    core::*, AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

pub const SID: &str = "__Host-gate-session";
pub const BROWSER: &str = "__Host-gate-browser";
pub const CALLBACK: &str = "/_gate/oidc/callback";
pub fn cookie(key: &str, value: &str, age: i64) -> String {
    format!("{key}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}")
}
fn random() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
fn hash(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(s.as_bytes()))
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn binding(h: &Host, p: &Provider) -> String {
    hash(&format!(
        "{}\n{}\n{}\n{}\n{:?}",
        h.origin, p.issuer, p.client, p.groups_claim, p.scopes
    ))
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub groups: Vec<String>,
    pub email: Option<String>,
    pub username: Option<String>,
    pub csrf: String,
}
#[derive(Serialize, Deserialize)]
struct Pending {
    nonce: String,
    verifier: String,
    target: String,
    browser: String,
}
pub struct Auth {
    db: PathBuf,
    http: reqwest::Client,
    secrets: HashMap<Text, ClientSecret>,
    metadata: Mutex<HashMap<Text, (Instant, CoreProviderMetadata)>>,
}
impl Auth {
    pub fn open() -> Result<Option<Arc<Self>>> {
        if SITE.policies.iter().all(|p| !p.check.is_empty()) {
            return Ok(None);
        }
        let db =
            PathBuf::from(std::env::var_os("STATE_DIRECTORY").context("STATE_DIRECTORY required")?)
                .join("sessions.sqlite");
        Connection::open(&db)?.execute_batch("PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS state(id TEXT PRIMARY KEY, site TEXT NOT NULL, kind INTEGER NOT NULL, data TEXT NOT NULL, expires INTEGER NOT NULL, seen INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS expiration ON state(expires);")?;
        let dir = PathBuf::from(
            std::env::var_os("CREDENTIALS_DIRECTORY").context("credentials directory missing")?,
        );
        let mut secrets = HashMap::new();
        for p in SITE.providers {
            let s = fs::read_to_string(dir.join(p.credential))?;
            let s = s.trim_end();
            ensure!(!s.is_empty(), "empty credential");
            secrets.insert(p.name, ClientSecret::new(s.into()));
        }
        Ok(Some(Arc::new(Self {
            db,
            secrets,
            http: reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?,
            metadata: Default::default(),
        })))
    }
    async fn sql<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let p = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let mut db = Connection::open(p)?;
            db.busy_timeout(Duration::from_secs(3))?;
            f(&mut db)
        })
        .await?
    }
    async fn metadata(&self, p: &Provider) -> Result<CoreProviderMetadata> {
        let mut cache = self.metadata.lock().await;
        if let Some((t, m)) = cache.get(p.name) {
            if t.elapsed() < Duration::from_secs(300) {
                return Ok(m.clone());
            }
        }
        let m = CoreProviderMetadata::discover_async(IssuerUrl::new(p.issuer.into())?, &self.http)
            .await
            .map_err(|_| anyhow::anyhow!("issuer discovery unavailable"))?;
        ensure!(
            m.authorization_endpoint().url().scheme() == "https"
                && m.token_endpoint()
                    .is_some_and(|e| e.url().scheme() == "https"),
            "invalid issuer endpoints"
        );
        cache.insert(p.name, (Instant::now(), m.clone()));
        Ok(m)
    }
    async fn put(
        &self,
        id: String,
        site: String,
        kind: i32,
        data: String,
        expires: i64,
    ) -> Result<()> {
        self.sql(move |db| {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM state WHERE expires<=?1 OR (kind=1 AND seen<=?2)",
                params![now(), now() - 1800],
            )?;
            if kind == 0 {
                ensure!(
                    tx.query_row("SELECT COUNT(*) FROM state WHERE kind=0", [], |r| r
                        .get::<_, i64>(0))?
                        < 4096,
                    "login transaction limit"
                )
            }
            tx.execute(
                "INSERT INTO state VALUES (?1,?2,?3,?4,?5,?6)",
                params![hash(&id), site, kind, data, expires, now()],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn start(
        &self,
        h: &Host,
        p: &Provider,
        target: String,
        browser: Option<&str>,
    ) -> Result<(String, String)> {
        ensure!(
            target.starts_with('/') && !target.starts_with("//") && !target.contains('\\'),
            "invalid target"
        );
        let client = CoreClient::from_provider_metadata(
            self.metadata(p).await?,
            ClientId::new(p.client.into()),
            self.secrets.get(p.name).cloned(),
        )
        .set_redirect_uri(RedirectUrl::new(format!("{}{CALLBACK}", h.origin))?);
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        for scope in p.scopes.iter().filter(|s| **s != "openid") {
            request = request.add_scope(Scope::new((*scope).into()));
        }
        let (url, state, nonce) = request.url();
        let browser = browser
            .filter(|b| b.len() == 43 && URL_SAFE_NO_PAD.decode(b).is_ok())
            .map(str::to_owned)
            .unwrap_or_else(random);
        let data = Pending {
            nonce: nonce.secret().clone(),
            verifier: verifier.secret().clone(),
            browser: hash(&browser),
            target,
        };
        self.put(
            state.secret().clone(),
            binding(h, p),
            0,
            serde_json::to_string(&data)?,
            now() + 300,
        )
        .await?;
        Ok((url.into(), cookie(BROWSER, &browser, 300)))
    }
    pub async fn callback(
        &self,
        h: &Host,
        p: &Provider,
        state: String,
        code: String,
        browser: &str,
    ) -> Result<(String, String)> {
        let site = binding(h, p);
        let id = hash(&state);
        let data: String = self.sql(move |db| {
            Ok(db.query_row(
                "DELETE FROM state WHERE id=?1 AND site=?2 AND kind=0 AND expires>?3 RETURNING data",
                params![id, site, now()],
                |r| r.get(0),
            )?)
        }).await?;
        let tx: Pending = serde_json::from_str(&data)?;
        ensure!(tx.browser == hash(browser), "invalid browser");
        let client = CoreClient::from_provider_metadata(
            self.metadata(p).await?,
            ClientId::new(p.client.into()),
            self.secrets.get(p.name).cloned(),
        )
        .set_redirect_uri(RedirectUrl::new(format!("{}{CALLBACK}", h.origin))?);
        let tokens = client
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(PkceCodeVerifier::new(tx.verifier))
            .request_async(&self.http)
            .await
            .map_err(|_| anyhow::anyhow!("code exchange failed"))?;
        let token = tokens
            .extra_fields()
            .id_token()
            .context("missing ID token")?;
        let verifier = client
            .id_token_verifier()
            .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
        let claims = token.claims(&verifier, &Nonce::new(tx.nonce))?;
        ensure!(
            claims
                .authorized_party()
                .is_none_or(|v| v.as_str() == p.client),
            "incorrect authorized party"
        );
        let raw = token.to_string();
        let payload = raw.split('.').nth(1).context("missing claims")?;
        let obj: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
        let groups = serde_json::from_value(obj.get(p.groups_claim).cloned().unwrap_or_default())
            .unwrap_or_default();
        let identity = Identity {
            subject: claims.subject().to_string(),
            issuer: p.issuer.into(),
            groups,
            email: claims
                .email()
                .filter(|_| claims.email_verified() == Some(true))
                .map(|v| v.to_string()),
            username: claims.preferred_username().map(|v| v.to_string()),
            csrf: random(),
        };
        let sid = random();
        let exp = claims.expiration().timestamp().min(now() + 8 * 3600);
        ensure!(exp > now(), "expired");
        self.put(
            sid.clone(),
            binding(h, p),
            1,
            serde_json::to_string(&identity)?,
            exp,
        )
        .await?;
        Ok((tx.target, cookie(SID, &sid, exp - now())))
    }
    pub async fn identity(
        &self,
        h: &Host,
        p: &Provider,
        sid: Option<&str>,
    ) -> Result<Option<Identity>> {
        let Some(s) = sid else { return Ok(None) };
        let id = hash(s);
        let site = binding(h, p);
        self.sql(move |db| {
            let v: Option<String> = db.query_row(
                "UPDATE state SET seen=?3 WHERE id=?1 AND site=?2 AND kind=1 AND expires>?3 AND seen>?4 RETURNING data",
                params![id, site, now(), now() - 1800],
                |r| r.get(0),
            ).optional()?;
            Ok(v.map(|s| serde_json::from_str(&s)).transpose()?)
        }).await
    }
    pub async fn logout(&self, sid: &str, identity: &Identity, csrf: &str) -> Result<()> {
        if csrf != identity.csrf {
            bail!("invalid csrf token")
        }
        let id = hash(sid);
        self.sql(move |db| {
            db.execute("DELETE FROM state WHERE id=? AND kind=1", [id])?;
            Ok(())
        })
        .await
    }
}
