//! Running Davell's own Tor instance.
//!
//! Davell starts Tor itself (with its own data directory and hidden service),
//! shows the connection progress and stops it again on exit. The ControlPort
//! is protected with cookie authentication.

use crate::storage::{make_private_dir, Paths};
use crate::text::sanitize_line;
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Port of the hidden service, as in the Python version.
pub const SERVICE_PORT: u16 = 6300;
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug)]
pub enum TorError {
    NotInstalled,
    DataDirInUse,
    Exited(Vec<String>),
    Timeout,
    Io(io::Error),
}

impl std::fmt::Display for TorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TorError::NotInstalled => write!(
                f,
                "Tor is not installed. Install it first, for example:\n    sudo pacman -S tor      (Arch)\n    sudo apt install tor    (Debian/Ubuntu)\n    sudo dnf install tor    (Fedora)"
            ),
            TorError::DataDirInUse => write!(
                f,
                "another Tor process is using Davell's Tor folder (maybe one started by the old Python Davell).\n    Stop it and try again, for example: pkill -f 'tor -f .*davell'"
            ),
            TorError::Exited(log) => {
                write!(f, "Tor stopped unexpectedly.")?;
                if !log.is_empty() {
                    write!(f, " Its last messages were:")?;
                    for line in log.iter().rev().take(6).rev() {
                        write!(f, "\n    {line}")?;
                    }
                }
                Ok(())
            }
            TorError::Timeout => write!(f, "connecting to the Tor network takes too long. Check your internet connection and try again."),
            TorError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl From<io::Error> for TorError {
    fn from(e: io::Error) -> Self {
        TorError::Io(e)
    }
}

pub struct Tor {
    child: Child,
    pub socks: SocketAddr,
    control: SocketAddr,
    cookie: PathBuf,
}

impl Drop for Tor {
    fn drop(&mut self) {
        if let Ok(mut c) = ControlConn::open(self.control, &self.cookie) {
            let _ = c.command("SIGNAL SHUTDOWN");
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Tor {
    /// Bootstrap progress in percent, with Tor's description of the step.
    pub fn progress(&self) -> Option<(u8, String)> {
        let mut c = ControlConn::open(self.control, &self.cookie).ok()?;
        parse_bootstrap(&c.getinfo("status/bootstrap-phase").ok()?)
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

fn free_port() -> io::Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn quote(path: &Path) -> String {
    let s = path.to_string_lossy();
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn read_torrc_control_port(torrc: &Path) -> Option<u16> {
    let text = std::fs::read_to_string(torrc).ok()?;
    text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        (parts.next()? == "ControlPort").then(|| parts.next()?.rsplit(':').next()?.parse().ok())?
    })
}

/// A Tor left running by an older Davell session (e.g. the Python version's
/// `start_tor`) keeps Davell's data directory locked. Ask it to stop.
fn stop_stale_tor(paths: &Paths) -> bool {
    let Some(port) = read_torrc_control_port(&paths.torrc()) else { return false };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let cookie = paths.tor_data().join("control_auth_cookie");
    let Ok(mut c) = ControlConn::open(addr, &cookie) else { return false };
    let ours = c.getinfo("config-file").ok().is_some_and(|f| {
        let f = f.trim_matches('"');
        Path::new(f).canonicalize().ok() == paths.torrc().canonicalize().ok()
    });
    if !ours || c.command("SIGNAL HALT").is_err() {
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_millis(500));
    true
}

/// Start Tor and wait until it is connected. `service_port` is the local port
/// Davell listens on; `progress` is called with the bootstrap percentage.
pub fn start(paths: &Paths, service_port: u16, mut progress: impl FnMut(u8, &str)) -> Result<Tor, TorError> {
    for dir in [paths.tor(), paths.tor_data(), paths.hidden_service()] {
        make_private_dir(&dir)?;
    }
    if stop_stale_tor(paths) {
        progress(0, "Stopped a Tor left running by an older Davell session");
    }

    let socks_port = free_port()?;
    let mut control_port = free_port()?;
    while control_port == socks_port {
        control_port = free_port()?;
    }
    // ExtendedErrors lets us tell "your friend is offline" apart from other problems.
    let torrc = format!(
        "SocksPort 127.0.0.1:{socks_port} ExtendedErrors\n\
         ControlPort 127.0.0.1:{control_port}\n\
         CookieAuthentication 1\n\
         DataDirectory {data}\n\
         HiddenServiceDir {hs}\n\
         HiddenServicePort {SERVICE_PORT} 127.0.0.1:{service_port}\n\
         Log notice stdout\n",
        data = quote(&paths.tor_data()),
        hs = quote(&paths.hidden_service()),
    );
    crate::storage::atomic_write(&paths.torrc(), torrc.as_bytes())?;

    let mut child = Command::new("tor")
        .arg("-f")
        .arg(paths.torrc())
        // Tor exits by itself if Davell dies without stopping it.
        .arg("__OwningControllerProcess")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| if e.kind() == io::ErrorKind::NotFound { TorError::NotInstalled } else { TorError::Io(e) })?;

    let log = Arc::new(Mutex::new(VecDeque::new()));
    for out in [child.stdout.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>)]
        .into_iter()
        .flatten()
    {
        let log = log.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let mut l = log.lock().unwrap();
                l.push_back(sanitize_line(&line));
                if l.len() > 40 {
                    l.pop_front();
                }
            }
        });
    }

    let control = SocketAddr::from(([127, 0, 0, 1], control_port));
    let cookie = paths.tor_data().join("control_auth_cookie");
    let mut tor = Tor { child, socks: SocketAddr::from(([127, 0, 0, 1], socks_port)), control, cookie };
    let started = Instant::now();
    let mut last = None;
    loop {
        if let Ok(Some(_)) = tor.child.try_wait() {
            std::thread::sleep(Duration::from_millis(100));
            let lines: Vec<String> = log.lock().unwrap().iter().cloned().collect();
            if lines.iter().any(|l| l.contains("another Tor process is running") || l.contains("Couldn't lock")) {
                return Err(TorError::DataDirInUse);
            }
            return Err(TorError::Exited(lines));
        }
        if let Some((pct, summary)) = tor.progress() {
            if last != Some(pct) {
                progress(pct, &summary);
                last = Some(pct);
            }
            if pct >= 100 && hostname(paths).is_some() {
                return Ok(tor);
            }
        }
        if started.elapsed() > BOOTSTRAP_TIMEOUT {
            return Err(TorError::Timeout);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// Our own onion host name, once Tor has created the hidden service.
pub fn hostname(paths: &Paths) -> Option<String> {
    let s = std::fs::read_to_string(paths.hidden_service().join("hostname")).ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

fn parse_bootstrap(s: &str) -> Option<(u8, String)> {
    let pct = s.split_whitespace().find_map(|w| w.strip_prefix("PROGRESS="))?.parse().ok()?;
    let summary = s.split("SUMMARY=\"").nth(1).and_then(|r| r.split('"').next()).unwrap_or("").to_string();
    Some((pct, summary))
}

/// Minimal Tor control protocol client.
struct ControlConn {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl ControlConn {
    fn open(addr: SocketAddr, cookie_hint: &Path) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut c = ControlConn { reader: BufReader::new(stream.try_clone()?), writer: stream };
        c.authenticate(cookie_hint)?;
        Ok(c)
    }

    fn command(&mut self, line: &str) -> io::Result<Vec<String>> {
        self.writer.write_all(format!("{line}\r\n").as_bytes())?;
        let mut lines = Vec::new();
        loop {
            let mut l = String::new();
            if self.reader.by_ref().take(8192).read_line(&mut l)? == 0 {
                return Err(io::Error::other("Tor control connection closed"));
            }
            let l = l.trim_end_matches(['\r', '\n']).to_string();
            let done = l.len() >= 4 && l.as_bytes()[3] == b' ';
            lines.push(l);
            if done {
                break;
            }
            if lines.len() > 200 {
                return Err(io::Error::other("Tor control reply too long"));
            }
        }
        if !lines.last().is_some_and(|l| l.starts_with("250")) {
            return Err(io::Error::other(format!("Tor refused: {}", lines.last().cloned().unwrap_or_default())));
        }
        Ok(lines)
    }

    fn authenticate(&mut self, cookie_hint: &Path) -> io::Result<()> {
        let info = self.command("PROTOCOLINFO 1")?;
        let auth = info.iter().find(|l| l.starts_with("250-AUTH ")).cloned().unwrap_or_default();
        let methods: Vec<&str> = auth
            .split_whitespace()
            .find_map(|w| w.strip_prefix("METHODS="))
            .map(|m| m.split(',').collect())
            .unwrap_or_default();
        if methods.contains(&"NULL") {
            self.command("AUTHENTICATE")?;
            return Ok(());
        }
        if methods.contains(&"COOKIE") || methods.contains(&"SAFECOOKIE") {
            let path = auth
                .split("COOKIEFILE=\"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .map(|p| PathBuf::from(p.replace("\\\\", "\\")))
                .unwrap_or_else(|| cookie_hint.to_path_buf());
            let cookie = std::fs::read(&path)?;
            if cookie.len() != 32 {
                return Err(io::Error::other("unexpected Tor cookie size"));
            }
            self.command(&format!("AUTHENTICATE {}", hex::encode(cookie)))?;
            return Ok(());
        }
        Err(io::Error::other("unsupported Tor authentication"))
    }

    fn getinfo(&mut self, key: &str) -> io::Result<String> {
        let lines = self.command(&format!("GETINFO {key}"))?;
        let prefix = format!("250-{key}=");
        lines
            .iter()
            .find_map(|l| l.strip_prefix(&prefix).map(str::to_string))
            .ok_or_else(|| io::Error::other("missing GETINFO value"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_line() {
        let s = "NOTICE BOOTSTRAP PROGRESS=45 TAG=loading_descriptors SUMMARY=\"Loading relay descriptors\"";
        assert_eq!(parse_bootstrap(s), Some((45, "Loading relay descriptors".into())));
    }
}
