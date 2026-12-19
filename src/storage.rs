//! Encrypted storage, file-compatible with the Python version.
//!
//! Format v2 (what Python `Storage.py` writes after the security fixes):
//!
//! ```text
//! "DVL2" | 2 | log2(N) | r | p | kdf_salt(16) | file_salt(16) | nonce(12) | ciphertext+tag
//! ```
//!
//! master key = scrypt(password, kdf_salt), file key = HKDF(master, file_salt,
//! "davell_storage_v2:" + purpose), AES-256-GCM with the header as AAD.
//! The old v1 format (HKDF straight from the password) is read and then
//! rewritten as v2.

use crate::crypto::{aes_gcm_decrypt, aes_gcm_encrypt, hkdf_sha256, random_bytes, Identity};
use serde_json::{Map, Value};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MIN_PASSWORD_CHARS: usize = 8;
const MAGIC: &[u8; 4] = b"DVL2";
const VERSION: u8 = 2;
const HEADER_LEN: usize = 8 + 16 + 16;
const MAX_FILE_SIZE: u64 = 50 * 1024 * 1024;
const PURPOSE_CERT: &[u8] = b"cert";
const PURPOSE_DATA: &[u8] = b"data";
const DEFAULT_PARAMS: KdfParams = KdfParams { log_n: 17, r: 8, p: 1 };

/// Where everything lives. Same layout as the Python version.
#[derive(Clone, Debug)]
pub struct Paths {
    pub root: PathBuf,
}

impl Paths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Paths { root: root.into() }
    }
    pub fn storage(&self) -> PathBuf { self.root.join("storage") }
    pub fn certs(&self) -> PathBuf { self.storage().join("certs") }
    pub fn cert(&self) -> PathBuf { self.certs().join("persistent_cert.pem") }
    pub fn sessions(&self) -> PathBuf { self.certs().join("signal_sessions.enc") }
    pub fn friends(&self) -> PathBuf { self.storage().join("friends.enc") }
    pub fn pending(&self) -> PathBuf { self.storage().join("pending_requests.enc") }
    pub fn sent(&self) -> PathBuf { self.storage().join("sent_requests.enc") }
    pub fn personal(&self) -> PathBuf { self.storage().join("PersonalInfo.enc") }
    pub fn history(&self) -> PathBuf { self.storage().join("message_history.enc") }
    pub fn tor(&self) -> PathBuf { self.root.join("tor") }
    pub fn tor_data(&self) -> PathBuf { self.tor().join("data") }
    pub fn hidden_service(&self) -> PathBuf { self.tor().join("hiddenService") }
    pub fn torrc(&self) -> PathBuf { self.tor().join("torrc") }

    /// Every encrypted JSON file (the Signal sessions and the message history
    /// are only kept for the Python version; this client never reads them).
    pub fn data_files(&self) -> Vec<PathBuf> {
        vec![self.friends(), self.pending(), self.sent(), self.personal(), self.sessions(), self.history()]
    }

    pub fn exists(&self) -> bool {
        self.cert().exists()
    }

    pub fn create_dirs(&self) -> io::Result<()> {
        for dir in [self.root.clone(), self.storage(), self.certs(), self.tor(), self.tor_data(), self.hidden_service()] {
            make_private_dir(&dir)?;
        }
        Ok(())
    }
}

pub fn make_private_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KdfParams {
    log_n: u8,
    r: u8,
    p: u8,
}

impl KdfParams {
    fn supported(&self) -> bool {
        (14..=20).contains(&self.log_n) && (1..=16).contains(&self.r) && (1..=4).contains(&self.p)
    }
}

/// The scrypt-derived master key. Derived once per session, so loading and
/// saving files does not pay the scrypt cost again.
pub struct Vault {
    salt: [u8; 16],
    params: KdfParams,
    master: Zeroizing<[u8; 32]>,
}

#[derive(Debug)]
pub enum StorageError {
    WrongPassword,
    CorruptCertificate,
    PasswordTooShort,
    Io(io::Error),
    Other(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::WrongPassword => write!(f, "wrong password"),
            StorageError::CorruptCertificate => write!(f, "your identity file is damaged"),
            StorageError::PasswordTooShort => write!(f, "the password must have at least {MIN_PASSWORD_CHARS} characters"),
            StorageError::Io(e) => write!(f, "{e}"),
            StorageError::Other(s) => write!(f, "{s}"),
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        StorageError::Io(e)
    }
}

fn scrypt_key(password: &str, salt: &[u8], params: KdfParams) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    if !params.supported() {
        return Err(StorageError::Other("unsupported encryption parameters".into()));
    }
    let p = scrypt::Params::new(params.log_n, params.r as u32, params.p as u32)
        .map_err(|_| StorageError::Other("invalid scrypt parameters".into()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password.as_bytes(), salt, &p, &mut out[..])
        .map_err(|_| StorageError::Other("scrypt failed".into()))?;
    Ok(out)
}

fn v2_header(blob: &[u8]) -> Option<([u8; 16], KdfParams)> {
    if blob.len() < HEADER_LEN + 12 + 16 || &blob[..4] != MAGIC || blob[4] != VERSION {
        return None;
    }
    let params = KdfParams { log_n: blob[5], r: blob[6], p: blob[7] };
    Some((blob[8..24].try_into().ok()?, params))
}

impl Vault {
    fn derive(password: &str, salt: [u8; 16], params: KdfParams) -> Result<Self, StorageError> {
        Ok(Vault { salt, params, master: scrypt_key(password, &salt, params)? })
    }

    pub fn create(password: &str) -> Result<Self, StorageError> {
        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(StorageError::PasswordTooShort);
        }
        Vault::derive(password, random_bytes(), DEFAULT_PARAMS)
    }

    /// Constant-time check that `password` is the one this vault was made from.
    pub fn check_password(&self, password: &str) -> bool {
        match scrypt_key(password, &self.salt, self.params) {
            Ok(k) => k.iter().zip(self.master.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0,
            Err(_) => false,
        }
    }

    fn file_key(&self, file_salt: &[u8], purpose: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0u8; 32]);
        let info = [b"davell_storage_v2:".as_slice(), purpose].concat();
        hkdf_sha256(Some(file_salt), &self.master[..], &info, &mut key[..]);
        key
    }

    fn encrypt(&self, plaintext: &[u8], purpose: &[u8]) -> Vec<u8> {
        let file_salt: [u8; 16] = random_bytes();
        let mut out = Vec::with_capacity(HEADER_LEN + 12 + plaintext.len() + 16);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[VERSION, self.params.log_n, self.params.r, self.params.p]);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&file_salt);
        let nonce: [u8; 12] = random_bytes();
        let ct = aes_gcm_encrypt(&self.file_key(&file_salt, purpose), &nonce, plaintext, &out[..HEADER_LEN]);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    fn decrypt(&self, blob: &[u8], purpose: &[u8]) -> Option<Vec<u8>> {
        let (salt, params) = v2_header(blob)?;
        if salt != self.salt || params != self.params {
            return None;
        }
        let key = self.file_key(&blob[24..HEADER_LEN], purpose);
        aes_gcm_decrypt(&key, &blob[HEADER_LEN..HEADER_LEN + 12], &blob[HEADER_LEN + 12..], &blob[..HEADER_LEN])
    }

    pub fn save_json(&self, path: &Path, value: &Map<String, Value>) -> io::Result<()> {
        let json = serde_json::to_vec(value).map_err(io::Error::other)?;
        atomic_write(path, &self.encrypt(&json, PURPOSE_DATA))
    }

    pub fn save_identity(&self, path: &Path, identity: &Identity) -> io::Result<()> {
        let pem = identity.to_pkcs8_pem();
        atomic_write(path, &self.encrypt(pem.as_bytes(), PURPOSE_CERT))
    }

    fn decrypt_json(&self, path: &Path) -> Option<Map<String, Value>> {
        let blob = read_limited(path).ok()?;
        let plain = Zeroizing::new(self.decrypt(&blob, PURPOSE_DATA)?);
        serde_json::from_slice(&plain).ok()
    }
}

/// Old v1 format (weak). Read-only, for migration.
fn decrypt_v1(password: &str, blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 32 + 12 + 16 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf_sha256(Some(&blob[..32]), password.as_bytes(), b"davell_storage_key_v2", &mut key[..]);
    aes_gcm_decrypt(&key, &blob[32..44], &blob[44..], b"")
}

fn decrypt_v1_data(password: &str, blob: &[u8]) -> Option<Vec<u8>> {
    let (body, flag) = blob.split_at(blob.len().checked_sub(1)?);
    if flag != [1] {
        return None; // "anonymous" v1 files used a random key that was never stored
    }
    decrypt_v1(password, body)
}

fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_FILE_SIZE {
        return Err(io::Error::other("file too large"));
    }
    fs::read(path)
}

/// Write a file atomically with mode 0600: a fresh temporary file
/// (O_EXCL, never following symlinks) that is then renamed over the target.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.{}.tmp", hex::encode(random_bytes::<6>())));
    let result = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Everything read at login.
pub struct Unlocked {
    pub vault: Vault,
    pub identity: Identity,
    /// Decrypted JSON of every data file that exists and could be read.
    pub data: Vec<(PathBuf, Map<String, Value>)>,
    /// Files rewritten from the old weak format or another session's key.
    pub upgraded: usize,
    /// Files that could not be read; they were moved aside, not overwritten.
    pub unreadable: Vec<PathBuf>,
}

impl Unlocked {
    pub fn take(&mut self, path: &Path) -> Map<String, Value> {
        match self.data.iter().position(|(p, _)| p == path) {
            Some(i) => self.data.remove(i).1,
            None => Map::new(),
        }
    }
}

/// Create a new identity protected by `password`.
pub fn create(paths: &Paths, password: &str, name: &str) -> Result<(Vault, Identity), StorageError> {
    let vault = Vault::create(password)?;
    paths.create_dirs()?;
    let identity = Identity::generate();
    vault.save_identity(&paths.cert(), &identity)?;
    let mut personal = Map::new();
    personal.insert("name".into(), Value::String(name.to_string()));
    vault.save_json(&paths.personal(), &personal)?;
    Ok((vault, identity))
}

/// Unlock existing data with `password`, upgrading old files on the way.
pub fn unlock(paths: &Paths, password: &str) -> Result<Unlocked, StorageError> {
    let blob = Zeroizing::new(read_limited(&paths.cert())?);

    let mut vault = None;
    let mut pem = None;
    let mut cert_needs_rewrite = false;
    if let Some((salt, params)) = v2_header(&blob) {
        let v = Vault::derive(password, salt, params)?;
        if let Some(p) = v.decrypt(&blob, PURPOSE_CERT) {
            pem = Some(Zeroizing::new(p));
            vault = Some(v);
        }
    }
    if pem.is_none() {
        // Old format (a v1 file may start with the magic bytes by chance).
        let p = decrypt_v1(password, &blob).ok_or(StorageError::WrongPassword)?;
        pem = Some(Zeroizing::new(p));
        vault = Some(Vault::create(password).or_else(|_| Vault::derive(password, random_bytes(), DEFAULT_PARAMS))?);
        cert_needs_rewrite = true;
    }
    let (vault, pem) = (vault.unwrap(), pem.unwrap());
    let pem = std::str::from_utf8(&pem).map_err(|_| StorageError::CorruptCertificate)?;
    let identity = Identity::from_pkcs8_pem(pem).ok_or(StorageError::CorruptCertificate)?;

    let mut upgraded = 0;
    if cert_needs_rewrite {
        vault.save_identity(&paths.cert(), &identity)?;
        upgraded += 1;
    }

    let mut other_vaults: Vec<Vault> = Vec::new();
    let mut data = Vec::new();
    let mut unreadable = Vec::new();
    for path in paths.data_files() {
        if !path.exists() {
            continue;
        }
        let blob = match read_limited(&path) {
            Ok(b) => b,
            Err(_) => {
                unreadable.push(path);
                continue;
            }
        };
        let mut current = false;
        let mut plain = vault.decrypt(&blob, PURPOSE_DATA);
        if plain.is_some() {
            current = true;
        } else if let Some((salt, params)) = v2_header(&blob) {
            // Written in another session with a different scrypt salt.
            if !other_vaults.iter().any(|v| v.salt == salt && v.params == params)
                && let Ok(v) = Vault::derive(password, salt, params) {
                    other_vaults.push(v);
                }
            plain = other_vaults.iter().find(|v| v.salt == salt).and_then(|v| v.decrypt(&blob, PURPOSE_DATA));
        }
        if plain.is_none() {
            plain = decrypt_v1_data(password, &blob);
        }
        let parsed: Option<Map<String, Value>> = plain.map(Zeroizing::new).and_then(|p| serde_json::from_slice(&p).ok());
        match parsed {
            Some(map) => {
                if !current {
                    vault.save_json(&path, &map)?;
                    upgraded += 1;
                }
                data.push((path, map));
            }
            None => {
                let aside = path.with_extension(format!("enc.unreadable-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")));
                let _ = fs::rename(&path, &aside);
                unreadable.push(aside);
            }
        }
    }
    Ok(Unlocked { vault, identity, data, upgraded, unreadable })
}

/// Re-encrypt the identity and every data file with a new password.
/// Nothing is written unless every file could be decrypted first.
pub fn change_password(paths: &Paths, vault: &Vault, identity: &Identity, new_password: &str) -> Result<Vault, StorageError> {
    let new_vault = Vault::create(new_password)?;
    let mut files = Vec::new();
    for path in paths.data_files() {
        if path.exists() {
            let map = vault
                .decrypt_json(&path)
                .ok_or_else(|| StorageError::Other(format!("{} could not be read, password not changed", path.display())))?;
            files.push((path, map));
        }
    }
    new_vault.save_identity(&paths.cert(), identity)?;
    for (path, map) in files {
        new_vault.save_json(&path, &map)?;
    }
    Ok(new_vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> Paths {
        let dir = std::env::temp_dir().join(format!("davell-test-{}", hex::encode(random_bytes::<6>())));
        Paths::new(dir)
    }

    #[test]
    fn create_unlock_change_password() {
        let paths = tmp();
        let (vault, identity) = create(&paths, "password123", "Alice").unwrap();
        let mut friends = Map::new();
        friends.insert("x".into(), Value::Bool(true));
        vault.save_json(&paths.friends(), &friends).unwrap();
        let mode = fs::metadata(paths.friends()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        assert!(matches!(unlock(&paths, "wrong password"), Err(StorageError::WrongPassword)));
        let mut u = unlock(&paths, "password123").unwrap();
        assert_eq!(u.upgraded, 0);
        assert_eq!(u.take(&paths.friends()), friends);
        assert!(u.vault.check_password("password123") && !u.vault.check_password("password124"));

        let new_vault = change_password(&paths, &u.vault, &identity, "another password").unwrap();
        assert!(unlock(&paths, "password123").is_err());
        let mut u2 = unlock(&paths, "another password").unwrap();
        assert_eq!(u2.take(&paths.personal()).get("name").unwrap(), "Alice");
        drop(new_vault);
        fs::remove_dir_all(&paths.root).unwrap();
    }
}
