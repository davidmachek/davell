//! Davell IDs.
//!
//! A Davell ID is the v3 onion address of a user's Tor hidden service, with the
//! base32 address re-encoded as unpadded URL-safe base64 (47 characters).
//! This matches `EncodeID.py` of the Python version.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha3::{Digest, Sha3_256};

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in s.bytes() {
        let v = B32.iter().position(|&x| x == c.to_ascii_lowercase())? as u64;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u64, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    while !out.len().is_multiple_of(8) {
        out.push('=');
    }
    out
}

/// Same rules as `validate_peer_id` in the (fixed) Python version: 16-64
/// characters of [A-Za-z0-9_-] and a canonical encoding (no look-alike IDs).
pub fn is_valid_peer_id(id: &str) -> bool {
    let len_ok = (16..=64).contains(&id.len());
    let chars_ok = id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !len_ok || !chars_ok {
        return false;
    }
    match URL_SAFE_NO_PAD.decode(id) {
        Ok(bytes) => URL_SAFE_NO_PAD.encode(bytes) == id,
        Err(_) => false,
    }
}

/// `xxxx.onion` host name for an ID.
pub fn onion_host(id: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(id).ok()?;
    Some(format!("{}.onion", base32_encode(&bytes)))
}

/// Davell ID for an onion host name (`xxxx.onion` or just `xxxx`).
pub fn id_from_onion(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches(".onion");
    let bytes = base32_decode(host)?;
    if bytes.len() != 35 {
        return None;
    }
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

fn onion_checksum_ok(bytes: &[u8]) -> bool {
    if bytes.len() != 35 || bytes[34] != 3 {
        return false;
    }
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(&bytes[..32]);
    h.update([3u8]);
    let digest = h.finalize();
    digest[..2] == bytes[32..34]
}

#[derive(Debug, PartialEq)]
pub enum IdError {
    Empty,
    WrongLength(usize),
    BadCharacters,
    Typo,
}

impl std::fmt::Display for IdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdError::Empty => write!(f, "the ID is empty"),
            IdError::WrongLength(n) => write!(f, "a Davell ID has 47 characters, this one has {n} - is part of it missing?"),
            IdError::BadCharacters => write!(f, "the ID contains characters that can't be in an ID"),
            IdError::Typo => write!(f, "this doesn't look like a valid ID - check it for typos"),
        }
    }
}

/// Parse an ID typed or pasted by the user. Accepts a Davell ID or an onion
/// address, and detects typos using the onion address checksum.
pub fn parse_user_id(input: &str) -> Result<String, IdError> {
    let s = input.trim().trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
    if s.is_empty() {
        return Err(IdError::Empty);
    }
    if s.ends_with(".onion") || (s.len() == 56 && s.bytes().all(|b| B32.contains(&b.to_ascii_lowercase()))) {
        let id = id_from_onion(s).ok_or(IdError::Typo)?;
        let bytes = URL_SAFE_NO_PAD.decode(&id).map_err(|_| IdError::Typo)?;
        return if onion_checksum_ok(&bytes) { Ok(id) } else { Err(IdError::Typo) };
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(IdError::BadCharacters);
    }
    if s.len() != 47 {
        return Err(IdError::WrongLength(s.len()));
    }
    if !is_valid_peer_id(s) {
        return Err(IdError::Typo);
    }
    let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| IdError::Typo)?;
    if !onion_checksum_ok(&bytes) {
        return Err(IdError::Typo);
    }
    Ok(s.to_string())
}

/// Short form for lists: first 8 characters.
pub fn short(id: &str) -> String {
    let head: String = id.chars().take(8).collect();
    format!("{head}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real v3 onion address (the Tor Project's website).
    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    #[test]
    fn roundtrip_and_checksum() {
        let id = id_from_onion(ONION).unwrap();
        assert_eq!(id.len(), 47);
        assert!(is_valid_peer_id(&id));
        assert_eq!(onion_host(&id).unwrap(), ONION);
        assert_eq!(parse_user_id(&id).unwrap(), id);
        assert_eq!(parse_user_id(ONION).unwrap(), id);
        let mut typo = id.clone().into_bytes();
        typo[10] = if typo[10] == b'A' { b'B' } else { b'A' };
        assert_eq!(parse_user_id(std::str::from_utf8(&typo).unwrap()), Err(IdError::Typo));
    }

    #[test]
    fn rejects_lookalike_and_newline() {
        let id = id_from_onion(ONION).unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = alphabet.find(id.chars().last().unwrap()).unwrap();
        let alt = format!("{}{}", &id[..46], alphabet.as_bytes()[last | 1] as char);
        if alt != id {
            assert!(!is_valid_peer_id(&alt));
        }
        assert!(!is_valid_peer_id(&format!("{id}\n")));
    }
}
