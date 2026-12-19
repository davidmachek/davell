//! Wire protocol (compatible with the Python version).
//!
//! Frames are a 4-byte big-endian length followed by the payload. The
//! handshake is plain JSON; afterwards every frame is
//! `nonce(12) | AES-256-GCM(JSON) | tag(16)` under the session key.
//!
//! Handshake: both sides send a fresh P-384 key signed with their long-term
//! identity key. The session key is HKDF(ECDH(ephemeral, ephemeral)), so
//! every connection has its own key (forward secrecy per connection).

use crate::crypto::{self, Ephemeral, Identity};
use p384::PublicKey;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: &str = "2.0";
/// Largest JSON payload we send (the Python version refuses bigger ones).
pub const MAX_PLAINTEXT: usize = 8192;
/// Largest frame we accept.
const MAX_FRAME: usize = 16384;
pub const MAX_CLOCK_SKEW_SECS: f64 = 300.0;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

pub fn now_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn timestamp_ok(v: Option<&Value>) -> bool {
    match v.and_then(Value::as_f64) {
        Some(t) => (now_secs() - t).abs() <= MAX_CLOCK_SKEW_SECS,
        None => false,
    }
}

#[derive(Debug)]
pub enum ProtocolError {
    Io(io::Error),
    Closed,
    TooLarge,
    Invalid(&'static str),
    BadSignature,
    /// The peer presented a different identity key than the one we have
    /// stored for it: possible impersonation.
    KeyMismatch,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolError::Io(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                write!(f, "the other side stopped responding")
            }
            ProtocolError::Io(e) => write!(f, "connection error: {e}"),
            ProtocolError::Closed => write!(f, "the connection was closed"),
            ProtocolError::TooLarge => write!(f, "message too large"),
            ProtocolError::Invalid(what) => write!(f, "invalid data from the other side ({what})"),
            ProtocolError::BadSignature => write!(f, "the other side's signature is invalid"),
            ProtocolError::KeyMismatch => write!(f, "the other side's identity key changed"),
        }
    }
}

impl From<io::Error> for ProtocolError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof { ProtocolError::Closed } else { ProtocolError::Io(e) }
    }
}

fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> Result<(), ProtocolError> {
    let len = u32::try_from(payload.len()).map_err(|_| ProtocolError::TooLarge)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

fn read_frame(stream: &mut TcpStream) -> Result<Option<Vec<u8>>, ProtocolError> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(ProtocolError::TooLarge);
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn send_plain(stream: &mut TcpStream, value: &Value) -> Result<(), ProtocolError> {
    let payload = serde_json::to_vec(value).map_err(|_| ProtocolError::Invalid("json"))?;
    if payload.len() > MAX_PLAINTEXT {
        return Err(ProtocolError::TooLarge);
    }
    write_frame(stream, &payload)
}

fn recv_plain(stream: &mut TcpStream) -> Result<Map<String, Value>, ProtocolError> {
    let frame = read_frame(stream)?.ok_or(ProtocolError::Closed)?;
    match serde_json::from_slice(&frame) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(ProtocolError::Invalid("handshake message")),
    }
}

/// An encrypted connection after a successful handshake.
pub struct Channel {
    stream: TcpStream,
    key: Zeroizing<[u8; 32]>,
}

impl Channel {
    pub fn send(&mut self, value: &Value) -> Result<(), ProtocolError> {
        let payload = Zeroizing::new(serde_json::to_vec(value).map_err(|_| ProtocolError::Invalid("json"))?);
        if payload.len() > MAX_PLAINTEXT {
            return Err(ProtocolError::TooLarge);
        }
        let nonce: [u8; 12] = crypto::random_bytes();
        let mut frame = nonce.to_vec();
        frame.extend(crypto::aes_gcm_encrypt(&self.key, &nonce, &payload, b""));
        write_frame(&mut self.stream, &frame)
    }

    /// Next message, or None when the other side closed the connection.
    pub fn recv(&mut self) -> Result<Option<Value>, ProtocolError> {
        let Some(frame) = read_frame(&mut self.stream)? else { return Ok(None) };
        if frame.len() < 28 {
            return Err(ProtocolError::Invalid("short frame"));
        }
        let plain = crypto::aes_gcm_decrypt(&self.key, &frame[..12], &frame[12..], b"")
            .ok_or(ProtocolError::Invalid("decryption failed"))?;
        let plain = Zeroizing::new(plain);
        serde_json::from_slice(&plain).map(Some).map_err(|_| ProtocolError::Invalid("json"))
    }

    pub fn set_timeout(&self, timeout: Duration) {
        let _ = self.stream.set_read_timeout(Some(timeout));
        let _ = self.stream.set_write_timeout(Some(timeout));
    }
}

/// Remembers recently seen message nonces to reject replayed messages.
#[derive(Default)]
pub struct NonceCache {
    seen: Mutex<HashMap<String, Instant>>,
}

impl NonceCache {
    const TTL: Duration = Duration::from_secs(300);
    const MAX_ENTRIES: usize = 100_000;

    pub fn check(&self, nonce: Option<&Value>) -> bool {
        let Some(nonce) = nonce.and_then(Value::as_str) else { return false };
        if !(16..=128).contains(&nonce.len()) {
            return false;
        }
        let mut seen = self.seen.lock().unwrap();
        let now = Instant::now();
        if seen.len() >= Self::MAX_ENTRIES / 2 {
            seen.retain(|_, t| now.duration_since(*t) < Self::TTL);
        }
        if seen.len() >= Self::MAX_ENTRIES || seen.contains_key(nonce) {
            return false;
        }
        seen.insert(nonce.to_string(), now);
        true
    }
}

pub fn message(kind: &str, mut fields: Value) -> Value {
    let obj = fields.as_object_mut().expect("message fields must be an object");
    obj.insert("type".into(), Value::String(kind.into()));
    obj.insert("nonce".into(), Value::String(crypto::random_nonce_hex()));
    obj.insert("timestamp".into(), json!(now_secs() as i64));
    fields
}

fn hello(kind: &str, identity: &Identity, eph: &Ephemeral) -> Value {
    let eph_pem = crypto::public_key_pem(&eph.public_key());
    message(kind, json!({
        "ephemeral_public": crypto::b64_encode(eph_pem.as_bytes()),
        "signature": crypto::b64_encode(&identity.sign(eph_pem.as_bytes())),
        "persistent_public": crypto::public_key_to_b64(&identity.public_key()),
        "protocol_version": PROTOCOL_VERSION,
        "connection_id": hex::encode(crypto::random_bytes::<8>()),
        // This client does not use the (never working) Signal layer of the
        // Python version, so it asks the other side not to set it up.
        "signal_support": false,
    }))
}

/// Check the other side's hello and return (ephemeral key, identity key).
fn check_hello(m: &Map<String, Value>, kind: &str, nonces: &NonceCache) -> Result<(PublicKey, PublicKey), ProtocolError> {
    if m.get("type").and_then(Value::as_str) != Some(kind) {
        return Err(ProtocolError::Invalid("unexpected handshake message"));
    }
    if m.get("protocol_version").and_then(Value::as_str) != Some(PROTOCOL_VERSION) {
        return Err(ProtocolError::Invalid("unsupported protocol version"));
    }
    if !nonces.check(m.get("nonce")) || !timestamp_ok(m.get("timestamp")) {
        return Err(ProtocolError::Invalid("stale or replayed handshake (is your clock correct?)"));
    }
    let field = |name| m.get(name).and_then(Value::as_str).ok_or(ProtocolError::Invalid("missing handshake field"));
    let eph_pem = crypto::b64_decode(field("ephemeral_public")?).ok_or(ProtocolError::Invalid("ephemeral key"))?;
    let eph = crypto::public_key_from_pem_bytes(&eph_pem).ok_or(ProtocolError::Invalid("ephemeral key"))?;
    let identity = crypto::public_key_from_b64(field("persistent_public")?).ok_or(ProtocolError::Invalid("identity key"))?;
    let sig = crypto::b64_decode(field("signature")?).ok_or(ProtocolError::Invalid("signature"))?;
    if !crypto::verify(&identity, &eph_pem, &sig) {
        return Err(ProtocolError::BadSignature);
    }
    Ok((eph, identity))
}

/// Outgoing side. `pin`: the identity key we expect (checked before the
/// handshake completes). Returns the channel and the peer's identity key.
pub fn client_handshake(
    mut stream: TcpStream,
    identity: &Identity,
    pin: Option<&PublicKey>,
    nonces: &NonceCache,
) -> Result<(Channel, PublicKey), ProtocolError> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let eph = Ephemeral::generate();
    send_plain(&mut stream, &hello("handshake_init", identity, &eph))?;
    let reply = recv_plain(&mut stream)?;
    let (peer_eph, peer_identity) = check_hello(&reply, "handshake_response", nonces)?;
    if let Some(pin) = pin
        && !crypto::keys_match(pin, &peer_identity) {
            return Err(ProtocolError::KeyMismatch);
        }
    send_plain(&mut stream, &message("handshake_complete", json!({ "signal_support": false })))?;
    let key = eph.session_key(&peer_eph);
    Ok((Channel { stream, key }, peer_identity))
}

/// Incoming side. The peer is anonymous (Tor): all we learn is an identity
/// key it proved it holds. Who it is gets checked per message against that key.
pub fn server_handshake(mut stream: TcpStream, identity: &Identity, nonces: &NonceCache) -> Result<(Channel, PublicKey), ProtocolError> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let init = recv_plain(&mut stream)?;
    let (peer_eph, peer_identity) = check_hello(&init, "handshake_init", nonces)?;
    let eph = Ephemeral::generate();
    send_plain(&mut stream, &hello("handshake_response", identity, &eph))?;
    let complete = recv_plain(&mut stream)?;
    if complete.get("type").and_then(Value::as_str) != Some("handshake_complete") {
        return Err(ProtocolError::Invalid("handshake not completed"));
    }
    let key = eph.session_key(&peer_eph);
    Ok((Channel { stream, key }, peer_identity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn handshake_and_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_id = Identity::generate();
        let server_pub = server_id.public_key();
        let t = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let nonces = NonceCache::default();
            let (mut ch, _) = server_handshake(s, &server_id, &nonces).unwrap();
            let m = ch.recv().unwrap().unwrap();
            ch.send(&message("message_ack", json!({"echo": m["text"]}))).unwrap();
        });
        let client = Identity::generate();
        let nonces = NonceCache::default();
        let (mut ch, peer) = client_handshake(TcpStream::connect(addr).unwrap(), &client, Some(&server_pub), &nonces).unwrap();
        assert!(crypto::keys_match(&peer, &server_pub));
        ch.send(&message("message", json!({"text": "hi"}))).unwrap();
        assert_eq!(ch.recv().unwrap().unwrap()["echo"], "hi");
        t.join().unwrap();
    }

    #[test]
    fn pin_mismatch_aborts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let _ = server_handshake(s, &Identity::generate(), &NonceCache::default());
        });
        let wrong = Identity::generate().public_key();
        let r = client_handshake(TcpStream::connect(addr).unwrap(), &Identity::generate(), Some(&wrong), &NonceCache::default());
        assert!(matches!(r, Err(ProtocolError::KeyMismatch)));
        t.join().unwrap();
    }

    #[test]
    fn replayed_nonce_rejected() {
        let cache = NonceCache::default();
        let n = json!("0123456789abcdef0123456789abcdef");
        assert!(cache.check(Some(&n)));
        assert!(!cache.check(Some(&n)));
        assert!(!cache.check(Some(&json!("short"))));
    }
}
