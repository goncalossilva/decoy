use crate::{
    bw::{Bw, Login},
    origin::Origin,
};
use base64::prelude::*;
use hudsucker::hyper::StatusCode;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::Mutex,
    time::{Instant, timeout_at},
};

pub struct Vault {
    state: Mutex<State>,
    bw: Mutex<Bw>,
    ttl: Duration,
}

#[derive(Default)]
struct State {
    current: Option<Arc<Snapshot>>,
    retry: Option<(Instant, &'static str)>,
}

pub struct Snapshot {
    pub entries: BTreeMap<Origin, Accounts>,
    expires: Instant,
}

// Keep collisions as separate accounts, never last-write-wins.
pub type Accounts = BTreeMap<String, Vec<Arc<Account>>>;

pub struct Account {
    pub id: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub has_totp: bool,
}

impl Vault {
    pub fn new(bw: Bw, ttl: Duration) -> Self {
        Self {
            state: Mutex::default(),
            bw: Mutex::new(bw),
            ttl,
        }
    }

    pub async fn snapshot(&self) -> Result<Arc<Snapshot>, &'static str> {
        let mut state = self.state.lock().await;
        if let Some(snapshot) = &state.current
            && Instant::now() < snapshot.expires
        {
            return Ok(snapshot.clone());
        }
        self.refresh(&mut state).await
    }

    // A forced sync or create can invalidate a snapshot before its TTL elapses.
    pub fn current(&self, snapshot: &Arc<Snapshot>) -> bool {
        Instant::now() < snapshot.expires
            && self.state.try_lock().is_ok_and(|state| {
                state
                    .current
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, snapshot))
            })
    }

    pub async fn totp(&self, snapshot: &Arc<Snapshot>, id: &str) -> Result<String, StatusCode> {
        timeout_at(snapshot.expires, async {
            let mut bw = self.bw.lock().await;
            if !self.current(snapshot) {
                return Err("expired snapshot");
            }
            bw.totp(id).await
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    pub async fn create(&self, name: &str, uri: &str, username: &str) -> Result<(), StatusCode> {
        let origin = Origin::from_uri(uri).ok_or(StatusCode::BAD_REQUEST)?;
        let slug = slug(name);
        if slug.is_empty()
            || username.trim().is_empty()
            || name.chars().chain(username.chars()).any(char::is_control)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut state = self.state.lock().await;
        let snapshot = self
            .refresh(&mut state)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if snapshot
            .entries
            .get(&origin)
            .is_some_and(|group| group.contains_key(&slug))
        {
            return Err(StatusCode::CONFLICT);
        }
        let mut random = [0; 24];
        getrandom::fill(&mut random).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let password = BASE64_URL_SAFE_NO_PAD.encode(random);
        // Invalidate before the write: a failed/cancelled CLI call may still have committed.
        state.current = None;
        self.bw
            .lock()
            .await
            .create(name, uri, username, &password)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)
    }

    // Serialize refreshes and writes. Readers never hold the state lock during
    // rewriting or TOTP generation. A failed refresh never extends freshness.
    async fn refresh(&self, state: &mut State) -> Result<Arc<Snapshot>, &'static str> {
        if let Some((retry_at, error)) = state.retry
            && Instant::now() < retry_at
        {
            return Err(error);
        }
        state.current = None;
        let expires = Instant::now() + self.ttl;
        let result = self
            .bw
            .lock()
            .await
            .sync()
            .await
            .and_then(|items| Snapshot::build(items, expires));
        match result {
            Ok(snapshot) => {
                let snapshot = Arc::new(snapshot);
                state.current = Some(snapshot.clone());
                state.retry = None;
                Ok(snapshot)
            }
            Err(error) => {
                state.retry = Some((Instant::now() + Duration::from_secs(2), error));
                eprintln!("vault refresh failed: {error}");
                Err(error)
            }
        }
    }
}

impl Snapshot {
    fn build(items: Vec<Login>, expires: Instant) -> Result<Self, &'static str> {
        let mut entries: BTreeMap<Origin, Accounts> = BTreeMap::new();
        for login in items {
            let origins: BTreeSet<_> = login
                .uris
                .iter()
                .filter_map(|s| Origin::from_uri(s))
                .collect();
            let slug = slug(&login.name);
            let account = Arc::new(Account {
                id: login.id,
                username: login.username.filter(|s| !s.is_empty()),
                password: login.password.filter(|s| !s.is_empty()),
                has_totp: login.has_totp,
            });
            for origin in origins {
                entries
                    .entry(origin)
                    .or_default()
                    .entry(slug.clone())
                    .or_default()
                    .push(account.clone());
            }
        }
        if Instant::now() >= expires {
            return Err("bw sync exceeded DECOY_SYNC_SECONDS");
        }
        Ok(Self { entries, expires })
    }
}

fn slug(name: &str) -> String {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}
