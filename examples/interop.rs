//! Test driver used by the Python <-> Rust compatibility tests.
//! Usage: interop <data-dir> <password> <onion-host> <socks-port> <listen-port>
//!        interop --unlock-only <data-dir> <password>
//! Reads commands from stdin ("add ID", "accept ID", "decline ID", "msg ID TEXT",
//! "friends"), prints "OK ...", "ERR ..." and "EVENT ..." lines.

use davell::app::{App, Event};
use davell::{ids, peer, server, storage};
use std::io::{BufRead, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

fn out(line: String) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}");
    let _ = o.flush();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "--unlock-only" {
        let paths = storage::Paths::new(&args[2]);
        match storage::unlock(&paths, &args[3]) {
            Ok(mut u) => {
                let friends = u.take(&paths.friends());
                let name = u.take(&paths.personal()).get("name").cloned();
                out(format!("OK upgraded={} unreadable={} friends={} name={}", u.upgraded, u.unreadable.len(), friends.len(), name.unwrap_or_default()));
            }
            Err(e) => out(format!("ERR {e}")),
        }
        return;
    }
    let paths = storage::Paths::new(&args[1]);
    let password = &args[2];
    if !paths.exists() {
        storage::create(&paths, password, "Alice (Rust)").unwrap();
    }
    let unlocked = storage::unlock(&paths, password).unwrap();
    let my_id = ids::id_from_onion(&args[3]).unwrap();
    let socks: SocketAddr = format!("127.0.0.1:{}", args[4]).parse().unwrap();
    let events = Box::new(|e: Event| out(format!("EVENT {e:?}")));
    let (app, _) = App::new(paths, unlocked, my_id.clone(), socks, events);
    let app = Arc::new(app);
    let listener = TcpListener::bind(format!("127.0.0.1:{}", args[5])).unwrap();
    let a = app.clone();
    std::thread::spawn(move || server::serve(a, listener));
    out(format!("READY {my_id} {}", davell::crypto::public_key_to_b64(&app.identity.public_key())));

    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let mut parts = line.splitn(3, ' ');
        let (cmd, id, rest) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let result = match cmd {
            "add" => peer::send_friend_request(&app, id).map(|_| "sent".to_string()),
            "accept" => peer::answer_request(&app, id, true).map(|_| "accepted".to_string()),
            "decline" => peer::answer_request(&app, id, false).map(|_| "declined".to_string()),
            "msg" => peer::send_message(&app, id, rest).map(|_| "delivered".to_string()),
            "remove" => {
                let mut st = app.state.lock().unwrap();
                st.friends.remove(id);
                app.save_friends(&st).unwrap();
                Ok("removed".to_string())
            }
            "friends" => {
                let st = app.state.lock().unwrap();
                Ok(format!(
                    "friends={:?} pending={:?} sent={:?}",
                    st.friends.iter().map(|(k, f)| (k.clone(), f.name.clone(), f.public_key.clone())).collect::<Vec<_>>(),
                    st.pending.keys().collect::<Vec<_>>(),
                    st.sent.keys().collect::<Vec<_>>()
                ))
            }
            _ => Ok("?".to_string()),
        };
        match result {
            Ok(s) => out(format!("OK {s}")),
            Err(e) => out(format!("ERR {e}")),
        }
    }
}
