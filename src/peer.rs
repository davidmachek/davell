//! Outgoing connections: messages, friend requests and answers to them.

use crate::app::{App, Friend};
use crate::crypto;
use crate::ids;
use crate::protocol::{self, Channel, ProtocolError};
use crate::text::sanitize_line;
use p384::PublicKey;
use serde_json::{json, Map, Value};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Tor may need a while to find an onion service the first time.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum PeerError {
    NotAFriend,
    OwnId,
    AlreadyFriends,
    NoSuchRequest,
    TooLong,
    /// The friend is not online (or their Davell is not running).
    Offline,
    /// Their Tor is online but Davell is not listening.
    NotRunning,
    Timeout,
    /// The peer presented a different identity key than expected.
    KeyMismatch,
    BadStoredKey,
    /// The other side refused, with its reason.
    Refused(String),
    NoAnswer,
    Network(String),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerError::NotAFriend => write!(f, "not in your friends list"),
            PeerError::OwnId => write!(f, "that's your own ID"),
            PeerError::AlreadyFriends => write!(f, "you are already friends"),
            PeerError::NoSuchRequest => write!(f, "there is no request from them"),
            PeerError::TooLong => write!(f, "the message is too long (about 8000 characters at most)"),
            PeerError::Offline => write!(f, "they seem to be offline right now"),
            PeerError::NotRunning => write!(f, "they are online, but Davell isn't running on their side"),
            PeerError::Timeout => write!(f, "the connection timed out (they may be offline, or Tor is slow - try again)"),
            PeerError::KeyMismatch => write!(
                f,
                "SECURITY WARNING: the person at this ID is not using the key you know. Someone may be impersonating them, \
                 or they reinstalled Davell. Nothing was sent. Check with them another way."
            ),
            PeerError::BadStoredKey => write!(f, "the key stored for them is damaged"),
            PeerError::Refused(why) => write!(f, "they refused it: {why}"),
            PeerError::NoAnswer => write!(f, "no confirmation came back, so it may not have arrived"),
            PeerError::Network(e) => write!(f, "{e}"),
        }
    }
}

impl From<ProtocolError> for PeerError {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::KeyMismatch => PeerError::KeyMismatch,
            ProtocolError::TooLarge => PeerError::TooLong,
            ProtocolError::Io(ref io) if matches!(io.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => PeerError::Timeout,
            other => PeerError::Network(other.to_string()),
        }
    }
}

/// SOCKS5 CONNECT through Tor, with a timeout and readable errors.
fn socks_connect(socks: SocketAddr, host: &str, port: u16) -> Result<TcpStream, PeerError> {
    let tor_down = |_| PeerError::Network("Tor is not running (try restarting Davell)".into());
    let mut s = TcpStream::connect_timeout(&socks, Duration::from_secs(5)).map_err(tor_down)?;
    s.set_read_timeout(Some(CONNECT_TIMEOUT)).ok();
    s.set_write_timeout(Some(CONNECT_TIMEOUT)).ok();
    let io_err = |e: io::Error| {
        if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
            PeerError::Timeout
        } else {
            PeerError::Network(format!("Tor connection failed: {e}"))
        }
    };

    s.write_all(&[5, 1, 0]).map_err(io_err)?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).map_err(io_err)?;
    if hello != [5, 0] {
        return Err(PeerError::Network("unexpected answer from Tor".into()));
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(io_err)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(io_err)?;
    match head[1] {
        0 => {}
        // 0xF0..0xF7 are Tor's onion service errors (ExtendedErrors).
        0x04 | 0xF0 | 0xF2 | 0xF3 => return Err(PeerError::Offline),
        0x05 => return Err(PeerError::NotRunning),
        0x06 | 0xF7 => return Err(PeerError::Timeout),
        0xF1 | 0xF6 => return Err(PeerError::Network("Tor says this ID is not a valid address".into())),
        code => return Err(PeerError::Network(format!("Tor could not connect (error {code:#x})"))),
    }
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).map_err(io_err)?;
            len[0] as usize + 2
        }
        _ => return Err(PeerError::Network("unexpected answer from Tor".into())),
    };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).map_err(io_err)?;
    Ok(s)
}

/// Connect to `id`'s onion service and run the handshake. Tor authenticates
/// the onion address, so the returned key really belongs to `id`. With
/// `pin`, the peer must present exactly that key.
pub fn connect(app: &App, id: &str, pin: Option<&PublicKey>) -> Result<(Channel, PublicKey), PeerError> {
    let host = ids::onion_host(id).ok_or(PeerError::Network("invalid ID".into()))?;
    let stream = socks_connect(app.socks, &host, crate::tor::SERVICE_PORT)?;
    Ok(protocol::client_handshake(stream, &app.identity, pin, &app.nonces)?)
}

fn wait_reply(ch: &mut Channel) -> Result<Map<String, Value>, PeerError> {
    ch.set_timeout(REPLY_TIMEOUT);
    match ch.recv() {
        Ok(Some(Value::Object(m))) => {
            if m.get("type").and_then(Value::as_str) == Some("error") {
                let why = m.get("message").and_then(Value::as_str).unwrap_or("no reason given");
                return Err(PeerError::Refused(explain_refusal(&sanitize_line(why))));
            }
            Ok(m)
        }
        Ok(_) => Err(PeerError::NoAnswer),
        Err(e) => Err(match PeerError::from(e) {
            PeerError::Timeout => PeerError::NoAnswer,
            other => other,
        }),
    }
}

fn explain_refusal(why: &str) -> String {
    match why {
        "Sender not authenticated" => "their Davell doesn't know you as a friend (yet). If they haven't accepted your request, wait for them; otherwise ask them to remove and re-add you".into(),
        "Public key does not match handshake" => "your request was malformed".into(),
        other => other.to_string(),
    }
}

/// Send a chat message to a friend.
pub fn send_message(app: &App, friend_id: &str, text: &str) -> Result<(), PeerError> {
    let (pin_b64, my_name) = {
        let st = app.state.lock().unwrap();
        let f = st.friends.get(friend_id).ok_or(PeerError::NotAFriend)?;
        (f.public_key.clone(), st.my_name.clone())
    };
    let pin = if pin_b64.is_empty() { None } else { Some(crypto::public_key_from_b64(&pin_b64).ok_or(PeerError::BadStoredKey)?) };

    let msg = protocol::message("message", json!({
        "message": text,
        "sender_info": { "name": my_name, "id": app.my_id },
    }));
    if serde_json::to_vec(&msg).map(|v| v.len()).unwrap_or(usize::MAX) > protocol::MAX_PLAINTEXT {
        return Err(PeerError::TooLong);
    }

    let (mut ch, peer_key) = connect(app, friend_id, pin.as_ref())?;
    if pin.is_none() {
        // Friends added by an older version may have no key yet. The onion
        // address authenticated this one, so pin it now.
        let mut st = app.state.lock().unwrap();
        if let Some(f) = st.friends.get_mut(friend_id) {
            f.public_key = crypto::public_key_to_b64(&peer_key);
            f.verified = true;
            let _ = app.save_friends(&st);
        }
    }
    ch.send(&msg)?;
    let reply = wait_reply(&mut ch)?;
    if reply.get("status").and_then(Value::as_str) == Some("delivered") {
        app.state.lock().unwrap().add_history(friend_id, true, text);
        Ok(())
    } else {
        Err(PeerError::NoAnswer)
    }
}

pub enum RequestOutcome {
    Sent,
    /// They already have us as a friend (e.g. we lost our data).
    AlreadyFriendsOnTheirSide,
}

/// Send a friend request.
pub fn send_friend_request(app: &App, id: &str) -> Result<RequestOutcome, PeerError> {
    let my_name = {
        let st = app.state.lock().unwrap();
        if id == app.my_id {
            return Err(PeerError::OwnId);
        }
        if st.friends.contains_key(id) {
            return Err(PeerError::AlreadyFriends);
        }
        st.my_name.clone()
    };
    let (mut ch, peer_key) = connect(app, id, None)?;
    ch.send(&protocol::message("friend_request", json!({
        "requester_id": app.my_id,
        "requester_name": my_name,
        "public_key": crypto::public_key_to_b64(&app.identity.public_key()),
    })))?;
    let reply = wait_reply(&mut ch)?;
    if reply.get("type").and_then(Value::as_str) != Some("friend_request_ack") {
        return Err(PeerError::NoAnswer);
    }
    let outcome = match reply.get("status").and_then(Value::as_str) {
        Some("received") => RequestOutcome::Sent,
        Some("already_friends") => RequestOutcome::AlreadyFriendsOnTheirSide,
        _ => return Err(PeerError::Refused("their list of waiting requests is full".into())),
    };
    // Remember the key their onion address presented: only its owner can
    // answer this request later.
    let mut st = app.state.lock().unwrap();
    st.record_sent(id, crypto::public_key_to_b64(&peer_key));
    let _ = app.save_sent(&st);
    Ok(outcome)
}

pub enum AnswerOutcome {
    Accepted,
    Declined,
    /// Declined locally; they could not be told because they are offline.
    DeclinedQuietly,
}

/// Accept or decline a friend request.
pub fn answer_request(app: &App, id: &str, accept: bool) -> Result<AnswerOutcome, PeerError> {
    let (request, my_name) = {
        let st = app.state.lock().unwrap();
        (st.pending.get(id).cloned().ok_or(PeerError::NoSuchRequest)?, st.my_name.clone())
    };
    let claimed_key = crypto::public_key_from_b64(&request.public_key);

    // Anyone can send a request that claims to come from `id`. Connecting to
    // that ID's onion address and requiring the key from the request proves
    // the request really came from its owner.
    let connection = match &claimed_key {
        Some(k) => connect(app, id, Some(k)),
        None => Err(PeerError::BadStoredKey),
    };
    let mut ch = match connection {
        Ok((ch, _)) => ch,
        Err(e) if accept => return Err(e),
        Err(_) => {
            let mut st = app.state.lock().unwrap();
            st.pending.remove(id);
            let _ = app.save_pending(&st);
            return Ok(AnswerOutcome::DeclinedQuietly);
        }
    };
    ch.send(&protocol::message("friend_request_response", json!({
        "responder_id": app.my_id,
        "responder_name": my_name,
        "status": if accept { "accepted" } else { "declined" },
    })))?;

    let mut st = app.state.lock().unwrap();
    st.pending.remove(id);
    if accept {
        st.friends.insert(
            id.to_string(),
            Friend {
                name: request.name.clone(),
                public_key: crypto::public_key_to_b64(claimed_key.as_ref().unwrap()),
                added: protocol::now_secs(),
                verified: true,
                extra: Map::new(),
            },
        );
        st.sent.remove(id);
        app.save_friends(&st).map_err(|e| PeerError::Network(format!("could not save: {e}")))?;
        let _ = app.save_sent(&st);
    }
    let _ = app.save_pending(&st);
    Ok(if accept { AnswerOutcome::Accepted } else { AnswerOutcome::Declined })
}
