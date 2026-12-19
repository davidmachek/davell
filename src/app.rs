//! Application state shared by the network threads and the user interface.

use crate::crypto::Identity;
use crate::ids;
use crate::protocol::{now_secs, NonceCache};
use crate::storage::{Paths, Unlocked, Vault};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub const MAX_PENDING_REQUESTS: usize = 50;
pub const MAX_SENT_REQUESTS: usize = 200;
const MAX_HISTORY: usize = 200;

// Field names and types follow the JSON the Python version stores. Unknown
// fields are kept (`extra`) so nothing is lost when the files are rewritten.

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Friend {
    #[serde(default)]
    pub name: String,
    /// base64 of the PEM public key; empty if not verified yet.
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub added: f64,
    #[serde(default)]
    pub verified: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default)]
    pub verified: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SentRequest {
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug)]
pub struct ChatLine {
    pub time: chrono::DateTime<chrono::Local>,
    pub from_me: bool,
    pub text: String,
}

#[derive(Default)]
pub struct State {
    pub my_name: String,
    personal_extra: Map<String, Value>,
    pub friends: BTreeMap<String, Friend>,
    pub pending: BTreeMap<String, Request>,
    pub sent: BTreeMap<String, SentRequest>,
    /// This session only: messages are never written to disk.
    pub history: HashMap<String, VecDeque<ChatLine>>,
}

impl State {
    pub fn add_history(&mut self, friend_id: &str, from_me: bool, text: &str) {
        let h = self.history.entry(friend_id.to_string()).or_default();
        h.push_back(ChatLine { time: chrono::Local::now(), from_me, text: text.to_string() });
        if h.len() > MAX_HISTORY {
            h.pop_front();
        }
    }

    pub fn friend_name(&self, id: &str) -> String {
        match self.friends.get(id) {
            Some(f) if !f.name.is_empty() => f.name.clone(),
            _ => ids::short(id),
        }
    }

    /// Friends sorted for display; the position + 1 is the number users can type.
    pub fn friends_sorted(&self) -> Vec<(String, Friend)> {
        let mut v: Vec<_> = self.friends.iter().map(|(k, f)| (k.clone(), f.clone())).collect();
        v.sort_by(|a, b| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()).then(a.0.cmp(&b.0)));
        v
    }

    pub fn requests_sorted(&self) -> Vec<(String, Request)> {
        let mut v: Vec<_> = self.pending.iter().map(|(k, r)| (k.clone(), r.clone())).collect();
        v.sort_by(|a, b| a.1.timestamp.total_cmp(&b.1.timestamp));
        v
    }

    pub fn record_sent(&mut self, id: &str, public_key_b64: String) {
        if !self.sent.contains_key(id) && self.sent.len() >= MAX_SENT_REQUESTS
            && let Some(oldest) = self.sent.iter().min_by(|a, b| a.1.timestamp.total_cmp(&b.1.timestamp)).map(|(k, _)| k.clone()) {
                self.sent.remove(&oldest);
            }
        self.sent.insert(id.to_string(), SentRequest { public_key: public_key_b64, timestamp: now_secs(), extra: Map::new() });
    }
}

fn parse_entries<T: for<'de> Deserialize<'de>>(map: Map<String, Value>, skipped: &mut usize) -> BTreeMap<String, T> {
    let mut out = BTreeMap::new();
    for (id, v) in map {
        match serde_json::from_value(v) {
            Ok(entry) if ids::is_valid_peer_id(&id) => {
                out.insert(id, entry);
            }
            _ => *skipped += 1,
        }
    }
    out
}

fn to_map<T: Serialize>(entries: &BTreeMap<String, T>) -> Map<String, Value> {
    entries.iter().map(|(k, v)| (k.clone(), serde_json::to_value(v).unwrap_or(Value::Null))).collect()
}

/// Something that happened in the background, for the UI to show.
#[derive(Clone, Debug)]
pub enum Event {
    Message { from_id: String, from_name: String, text: String },
    FriendRequest { id: String, name: String },
    RequestAccepted { id: String, name: String },
    RequestDeclined { id: String, name: String },
    /// A message or answer was refused because the sender could not prove who it is.
    Blocked { claimed_id: String, claimed_name: Option<String>, reason: BlockReason },
    RequestDropped { id: String },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BlockReason {
    NotAFriend,
    KeyNotVerified,
    WrongKey,
    UnexpectedAnswer,
}

pub struct App {
    pub paths: Paths,
    pub identity: Identity,
    pub my_id: String,
    vault: Mutex<Vault>,
    pub state: Mutex<State>,
    pub socks: SocketAddr,
    pub nonces: NonceCache,
    pub events: Box<dyn Fn(Event) + Send + Sync>,
    send_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

pub struct LoadReport {
    pub skipped_entries: usize,
}

impl App {
    pub fn new(
        paths: Paths,
        mut unlocked: Unlocked,
        my_id: String,
        socks: SocketAddr,
        events: Box<dyn Fn(Event) + Send + Sync>,
    ) -> (Self, LoadReport) {
        let mut skipped = 0;
        let mut personal = unlocked.take(&paths.personal());
        let my_name = match personal.remove("name") {
            Some(Value::String(s)) => s,
            _ => String::new(),
        };
        let state = State {
            my_name,
            personal_extra: personal,
            friends: parse_entries(unlocked.take(&paths.friends()), &mut skipped),
            pending: parse_entries(unlocked.take(&paths.pending()), &mut skipped),
            sent: parse_entries(unlocked.take(&paths.sent()), &mut skipped),
            history: HashMap::new(),
        };
        let app = App {
            paths,
            identity: unlocked.identity,
            my_id,
            vault: Mutex::new(unlocked.vault),
            state: Mutex::new(state),
            socks,
            nonces: NonceCache::default(),
            events,
            send_locks: Mutex::new(HashMap::new()),
        };
        (app, LoadReport { skipped_entries: skipped })
    }

    pub fn emit(&self, event: Event) {
        (self.events)(event)
    }

    pub fn save_friends(&self, st: &State) -> std::io::Result<()> {
        self.vault.lock().unwrap().save_json(&self.paths.friends(), &to_map(&st.friends))
    }

    pub fn save_pending(&self, st: &State) -> std::io::Result<()> {
        self.vault.lock().unwrap().save_json(&self.paths.pending(), &to_map(&st.pending))
    }

    pub fn save_sent(&self, st: &State) -> std::io::Result<()> {
        self.vault.lock().unwrap().save_json(&self.paths.sent(), &to_map(&st.sent))
    }

    pub fn save_personal(&self, st: &State) -> std::io::Result<()> {
        let mut map = st.personal_extra.clone();
        map.insert("name".into(), Value::String(st.my_name.clone()));
        self.vault.lock().unwrap().save_json(&self.paths.personal(), &map)
    }

    pub fn check_password(&self, password: &str) -> bool {
        self.vault.lock().unwrap().check_password(password)
    }

    pub fn change_password(&self, new_password: &str) -> Result<(), crate::storage::StorageError> {
        let _st = self.state.lock().unwrap(); // no saves while files are re-encrypted
        let mut vault = self.vault.lock().unwrap();
        let new_vault = crate::storage::change_password(&self.paths, &vault, &self.identity, new_password)?;
        *vault = new_vault;
        Ok(())
    }

    /// Messages to the same friend are sent one after another, in order.
    pub fn send_lock(&self, friend_id: &str) -> Arc<Mutex<()>> {
        self.send_locks.lock().unwrap().entry(friend_id.to_string()).or_default().clone()
    }
}
