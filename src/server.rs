//! Incoming connections from the hidden service.

use crate::app::{App, BlockReason, Event, Request, MAX_PENDING_REQUESTS};
use crate::crypto;
use crate::ids;
use crate::protocol::{self, Channel};
use crate::text::{clean_name, sanitize_message};
use p384::PublicKey;
use serde_json::{json, Map, Value};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_CONNECTIONS: usize = 16;
const MAX_MESSAGES_PER_CONNECTION: usize = 100;
const MAX_TEXT_CHARS: usize = 8192;

/// Accept connections forever (run in its own thread).
pub fn serve(app: Arc<App>, listener: TcpListener) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        // Bounded: a flood of idle connections cannot exhaust threads.
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (app, active) = (app.clone(), active.clone());
        std::thread::spawn(move || {
            handle(&app, stream);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn handle(app: &App, stream: TcpStream) {
    let Ok((mut ch, peer_key)) = protocol::server_handshake(stream, &app.identity, &app.nonces) else { return };
    ch.set_timeout(Duration::from_secs(60));
    for _ in 0..MAX_MESSAGES_PER_CONNECTION {
        let Ok(Some(Value::Object(msg))) = ch.recv() else { break };
        if !app.nonces.check(msg.get("nonce")) || !protocol::timestamp_ok(msg.get("timestamp")) {
            continue;
        }
        let result = match msg.get("type").and_then(Value::as_str) {
            Some("message") => on_message(app, &mut ch, &msg, &peer_key),
            Some("friend_request") => on_friend_request(app, &mut ch, &msg, &peer_key),
            Some("friend_request_response") => {
                on_request_answer(app, &msg, &peer_key);
                Ok(())
            }
            Some("signal_message") => reply_error(&mut ch, "Signal messages are not supported by this client"),
            _ => reply_error(&mut ch, "Unknown message type"),
        };
        if result.is_err() {
            break;
        }
    }
}

fn reply_error(ch: &mut Channel, text: &str) -> Result<(), protocol::ProtocolError> {
    ch.send(&protocol::message("error", json!({ "message": text })))
}

fn str_field<'a>(m: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    m.get(key).and_then(Value::as_str)
}

fn on_message(app: &App, ch: &mut Channel, msg: &Map<String, Value>, peer_key: &PublicKey) -> Result<(), protocol::ProtocolError> {
    let Some(text) = str_field(msg, "message") else { return reply_error(ch, "Invalid message") };
    if text.chars().count() > MAX_TEXT_CHARS {
        return reply_error(ch, "Message too long");
    }
    let sender = msg.get("sender_info").and_then(Value::as_object);
    let sender_id = sender.and_then(|s| str_field(s, "id")).unwrap_or("");
    let claimed_name = sender.and_then(|s| str_field(s, "name")).and_then(clean_name);

    // The sender ID in the message is just a claim. Accept it only if the key
    // the peer proved in the handshake is the key pinned for that friend.
    let from_name = {
        let mut st = app.state.lock().unwrap();
        let reason = match st.friends.get(sender_id) {
            None => Some(BlockReason::NotAFriend),
            Some(f) if f.public_key.is_empty() => Some(BlockReason::KeyNotVerified),
            Some(f) => match crypto::public_key_from_b64(&f.public_key) {
                Some(k) if crypto::keys_match(&k, peer_key) => None,
                _ => Some(BlockReason::WrongKey),
            },
        };
        if let Some(reason) = reason {
            drop(st);
            if ids::is_valid_peer_id(sender_id) {
                app.emit(Event::Blocked { claimed_id: sender_id.to_string(), claimed_name, reason });
            }
            return reply_error(ch, "Sender not authenticated");
        }
        st.add_history(sender_id, false, text);
        st.friend_name(sender_id)
    };

    app.emit(Event::Message { from_id: sender_id.to_string(), from_name, text: sanitize_message(text) });
    ch.send(&protocol::message("message_ack", json!({ "status": "delivered" })))
}

fn on_friend_request(app: &App, ch: &mut Channel, msg: &Map<String, Value>, peer_key: &PublicKey) -> Result<(), protocol::ProtocolError> {
    let requester_id = str_field(msg, "requester_id").unwrap_or("");
    if !ids::is_valid_peer_id(requester_id) {
        return reply_error(ch, "Invalid requester ID");
    }
    let Some(name) = str_field(msg, "requester_name").and_then(clean_name) else { return reply_error(ch, "Invalid name") };
    let Some(claimed_key) = str_field(msg, "public_key").and_then(crypto::public_key_from_b64) else {
        return reply_error(ch, "Invalid public key");
    };
    // The requester must hold the private key of the key it asks us to store.
    if !crypto::keys_match(&claimed_key, peer_key) {
        return reply_error(ch, "Public key does not match handshake");
    }

    let (mut notify, mut dropped) = (false, false);
    let status = {
        let mut st = app.state.lock().unwrap();
        let existing_same_key = st
            .pending
            .get(requester_id)
            .and_then(|r| crypto::public_key_from_b64(&r.public_key))
            .is_some_and(|k| crypto::keys_match(&k, &claimed_key));
        if st.friends.contains_key(requester_id) {
            "already_friends"
        } else if existing_same_key {
            "received"
        } else if !st.pending.contains_key(requester_id) && st.pending.len() >= MAX_PENDING_REQUESTS {
            dropped = true;
            "failed"
        } else {
            // Not verified yet: ownership of the onion address behind
            // requester_id is proven when accepting (we connect there and
            // require this key). A newer request replaces an older one, so
            // nobody can block someone else's ID by asking first.
            st.pending.insert(
                requester_id.to_string(),
                Request {
                    name: name.clone(),
                    public_key: crypto::public_key_to_b64(&claimed_key),
                    timestamp: protocol::now_secs(),
                    verified: false,
                    extra: Map::new(),
                },
            );
            match app.save_pending(&st) {
                Ok(()) => {
                    notify = true;
                    "received"
                }
                Err(_) => "failed",
            }
        }
    };
    if notify {
        app.emit(Event::FriendRequest { id: requester_id.to_string(), name });
    } else if dropped {
        app.emit(Event::RequestDropped { id: requester_id.to_string() });
    }
    ch.send(&protocol::message("friend_request_ack", json!({ "status": status })))
}

fn on_request_answer(app: &App, msg: &Map<String, Value>, peer_key: &PublicKey) {
    let responder_id = str_field(msg, "responder_id").unwrap_or("");
    if !ids::is_valid_peer_id(responder_id) {
        return;
    }
    let status = str_field(msg, "status").unwrap_or("");
    let name = str_field(msg, "responder_name").and_then(clean_name);

    let mut st = app.state.lock().unwrap();
    // Only the owner of the key we saw on responder_id's onion address (when
    // we sent the request) can answer it.
    let key_ok = st
        .sent
        .get(responder_id)
        .and_then(|s| crypto::public_key_from_b64(&s.public_key))
        .is_some_and(|k| crypto::keys_match(&k, peer_key));
    if !key_ok {
        drop(st);
        app.emit(Event::Blocked { claimed_id: responder_id.to_string(), claimed_name: name, reason: BlockReason::UnexpectedAnswer });
        return;
    }
    let name = name.unwrap_or_else(|| "Friend".to_string());
    let key_b64 = st.sent.get(responder_id).map(|s| s.public_key.clone()).unwrap_or_default();
    match status {
        "accepted" => {
            st.sent.remove(responder_id);
            if !st.friends.contains_key(responder_id) {
                st.friends.insert(
                    responder_id.to_string(),
                    crate::app::Friend { name: name.clone(), public_key: key_b64, added: protocol::now_secs(), verified: true, extra: Map::new() },
                );
            }
            st.pending.remove(responder_id);
            let _ = app.save_friends(&st);
            let _ = app.save_pending(&st);
            let _ = app.save_sent(&st);
            drop(st);
            app.emit(Event::RequestAccepted { id: responder_id.to_string(), name });
        }
        "declined" => {
            st.sent.remove(responder_id);
            let _ = app.save_sent(&st);
            drop(st);
            app.emit(Event::RequestDeclined { id: responder_id.to_string(), name });
        }
        _ => {}
    }
}
