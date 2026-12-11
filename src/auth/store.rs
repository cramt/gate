use super::{binding, hash, now, random, Identity, Pending, CALLBACK};
use crate::{model::Provider, site::SITE};
use anyhow::{ensure, Context, Result};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

// Keys are hashes of high-entropy browser tokens. Payloads are private to Gate.
const LOGINS: TableDefinition<&str, (&str, i64, &[u8])> = TableDefinition::new("logins_v1");
const SESSIONS: TableDefinition<&str, (&str, i64, i64, &[u8])> =
    TableDefinition::new("sessions_v1");
const IDLE: i64 = 1800;
const MAX_TOUCHES: usize = 256;
const MAX_LOGINS: u64 = 4096;

pub(super) struct Store {
    db: Database,
    touches: RwLock<HashMap<String, i64>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let db = Database::create(path)?;
        let tx = db.begin_write()?;
        tx.open_table(LOGINS)?;
        tx.open_table(SESSIONS)?;
        tx.commit()?;
        let store = Arc::new(Self {
            db,
            touches: Default::default(),
        });
        let weak = Arc::downgrade(&store);
        std::thread::Builder::new()
            .name("gate-session-flush".into())
            .spawn(move || {
                let mut last_prune = Instant::now();
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let Some(store) = weak.upgrade() else { break };
                    let prune = last_prune.elapsed() >= Duration::from_secs(300);
                    let mut touches = store.touches.write().unwrap();
                    match store.flush(&mut touches, prune) {
                        Ok(()) if prune => last_prune = Instant::now(),
                        Err(err) => log::error!("session store maintenance: {err}"),
                        _ => (),
                    }
                }
            })?;
        Ok(store)
    }

    fn flush(&self, touches: &mut HashMap<String, i64>, prune: bool) -> Result<()> {
        if touches.is_empty() && !prune {
            return Ok(());
        }
        let tx = self.db.begin_write()?;
        {
            let mut sessions = tx.open_table(SESSIONS)?;
            for (id, &seen) in touches.iter() {
                // Only update an existing record. A concurrent logout always wins.
                if let Some(mut entry) = sessions.get_mut(id.as_str())? {
                    let (site, expires, old_seen, identity) = entry.value();
                    let site = site.to_owned();
                    let identity = identity.to_vec();
                    entry.insert((
                        site.as_str(),
                        expires,
                        old_seen.max(seen),
                        identity.as_slice(),
                    ))?;
                }
            }
            if prune {
                let t = now();
                sessions.retain(|_, (_, exp, seen, _)| exp > t && seen > t - IDLE)?;
                tx.open_table(LOGINS)?.retain(|_, (_, exp, _)| exp > t)?;
            }
        }
        tx.commit()?;
        touches.clear();
        Ok(())
    }

    pub fn start(&self, state: String, site: String, pending: Pending) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut logins = tx.open_table(LOGINS)?;
            let t = now();
            if logins.len()? >= MAX_LOGINS {
                logins.retain(|_, (_, exp, _)| exp > t)?;
                ensure!(logins.len()? < MAX_LOGINS, "login transaction limit");
            }
            let data = serde_json::to_vec(&pending)?;
            let old = logins.insert(
                hash(&state).as_str(),
                (site.as_str(), t + 300, data.as_slice()),
            )?;
            ensure!(old.is_none(), "duplicate login token");
        }
        tx.commit()?;
        Ok(())
    }

    pub fn handoff(&self, p: &Provider, state: &str, code: String) -> Result<String> {
        let ticket = random();
        let tx = self.db.begin_write()?;
        let origin = {
            let mut logins = tx.open_table(LOGINS)?;
            let record = logins
                .remove(hash(state).as_str())?
                .context("unknown state")?;
            let (site, exp, data) = record.value();
            ensure!(exp > now(), "expired state");
            let host = SITE
                .hosts
                .iter()
                .find(|h| binding(h, p) == site)
                .context("unknown login origin")?;
            let mut pending: Pending = serde_json::from_slice(data)?;
            ensure!(pending.code.is_none(), "expected original login state");
            pending.code = Some(code);
            let data = serde_json::to_vec(&pending)?;
            let site = site.to_owned();
            drop(record);
            let old = logins.insert(
                hash(&ticket).as_str(),
                (site.as_str(), exp, data.as_slice()),
            )?;
            ensure!(old.is_none(), "duplicate ticket");
            host.origin
        };
        tx.commit()?;
        Ok(format!("{origin}{CALLBACK}?ticket={ticket}"))
    }

    pub fn consume(&self, token: &str, site: &str, browser: &str, shared: bool) -> Result<Pending> {
        let tx = self.db.begin_write()?;
        let pending = {
            let mut logins = tx.open_table(LOGINS)?;
            let record = logins
                .remove(hash(token).as_str())?
                .context("unknown login")?;
            let (owner, exp, data) = record.value();
            ensure!(site == owner && exp > now(), "invalid login");
            let pending: Pending = serde_json::from_slice(data)?;
            ensure!(
                pending.code.is_some() == shared && pending.browser == hash(browser),
                "invalid browser or callback"
            );
            pending
        };
        tx.commit()?;
        Ok(pending)
    }

    pub fn create_session(
        &self,
        id: &str,
        site: &str,
        identity: &Identity,
        expires: i64,
    ) -> Result<()> {
        let tx = self.db.begin_write()?;
        let data = serde_json::to_vec(identity)?;
        ensure!(
            tx.open_table(SESSIONS)?
                .insert(hash(id).as_str(), (site, expires, now(), data.as_slice()))?
                .is_none(),
            "duplicate session"
        );
        tx.commit()?;
        Ok(())
    }

    pub fn identity(&self, token: &str, site: &str) -> Result<Option<Identity>> {
        let id = hash(token);
        let touches = self.touches.read().unwrap();
        let tx = self.db.begin_read()?;
        let sessions = tx.open_table(SESSIONS)?;
        let Some(record) = sessions.get(id.as_str())? else {
            return Ok(None);
        };
        let (owner, expires, seen, data) = record.value();
        let t = now();
        let seen = touches.get(&id).copied().unwrap_or(seen).max(seen);
        if owner != site || expires <= t || seen <= t - IDLE {
            return Ok(None);
        }
        let identity = serde_json::from_slice(data)?;
        if seen >= t {
            return Ok(Some(identity));
        }
        drop(touches);
        let mut touches = self.touches.write().unwrap();
        if touches.len() >= MAX_TOUCHES {
            self.flush(&mut touches, false)?;
        }
        let latest = touches.entry(id).or_insert(t);
        *latest = (*latest).max(t);
        Ok(Some(identity))
    }

    pub fn logout(&self, token: &str) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(SESSIONS)?.remove(hash(token).as_str())?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::backends::InMemoryBackend;

    #[test]
    fn activity_flush_preserves_logout_and_expiry() -> Result<()> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let store = Store {
            db,
            touches: Default::default(),
        };
        let user = Identity {
            subject: "operator".into(),
            issuer: "demo".into(),
            username: None,
            email: None,
            groups: vec![],
            csrf: "fixture".into(),
        };
        let data = serde_json::to_vec(&user)?;
        let t = now();
        let tx = store.db.begin_write()?;
        tx.open_table(LOGINS)?;
        {
            let mut rows = tx.open_table(SESSIONS)?;
            for (id, expires, seen) in [
                ("live", t + 600, t - 10),
                ("logout", t + 600, t - 10),
                ("idle", t + 600, t - IDLE),
                ("expired", t, t),
            ] {
                rows.insert(hash(id).as_str(), ("app", expires, seen, data.as_slice()))?;
            }
        }
        tx.commit()?;
        assert!(store.identity("live", "other")?.is_none());
        assert!(store.identity("idle", "app")?.is_none());
        assert!(store.identity("expired", "app")?.is_none());
        for id in ["live", "live", "logout"] {
            assert!(store.identity(id, "app")?.is_some());
        }
        store.logout("logout")?;
        let mut touches = store.touches.write().unwrap();
        assert_eq!(touches.len(), 2);
        store.flush(&mut touches, true)?;
        assert!(touches.is_empty());
        let tx = store.db.begin_read()?;
        let sessions = tx.open_table(SESSIONS)?;
        assert_eq!(sessions.len()?, 1);
        assert!(sessions.get(hash("live").as_str())?.unwrap().value().2 >= t);
        Ok(())
    }
}
