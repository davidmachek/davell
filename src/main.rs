//! Davell: private, peer-to-peer messages over Tor.

mod cli;
mod ui;

use davell::app::App;
use davell::storage::{self, Paths, StorageError, Unlocked};
use davell::text::clean_name;
use davell::{ids, tor};
use std::io::{IsTerminal, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use ui::{bold, cyan, dim};

const USAGE: &str = "\
Davell - private messages over Tor

Usage: davell [options]

Options:
  -d, --data-dir <folder>  where your identity and friends are kept
                           (default: ~/.local/share/davell, or the old
                           /usr/share/davell if you used the Python version)
      --no-color           don't use colors
  -h, --help               show this help
  -V, --version            show the version

Once it runs, type help to see the commands.";

struct Args {
    data_dir: Option<PathBuf>,
    no_color: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args { data_dir: None, no_color: false };
    let mut it = std::env::args_os().skip(1);
    while let Some(a) = it.next() {
        let s = a.to_string_lossy().into_owned();
        match s.as_str() {
            "-h" | "--help" | "help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("davell {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--no-color" | "--no-colour" => args.no_color = true,
            "-d" | "--data-dir" => args.data_dir = Some(it.next().ok_or("--data-dir needs a folder")?.into()),
            _ if s.starts_with("--data-dir=") => args.data_dir = Some(s["--data-dir=".len()..].into()),
            _ => return Err(format!("unknown option \"{s}\". Try: davell --help")),
        }
    }
    Ok(args)
}

const LEGACY_DIR: &str = "/usr/share/davell";

enum DataDir {
    Ready(PathBuf),
    /// The old Python data exists but this user may not read it.
    LegacyNoAccess,
}

fn user_data_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_DATA_HOME").filter(|x| !x.is_empty()) {
        return PathBuf::from(x).join("davell");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".local/share/davell")
}

fn find_data_dir(explicit: Option<PathBuf>) -> DataDir {
    if let Some(d) = explicit.or_else(|| std::env::var_os("DAVELL_HOME").filter(|x| !x.is_empty()).map(PathBuf::from)) {
        return DataDir::Ready(d);
    }
    let user = user_data_dir();
    if Paths::new(&user).exists() {
        return DataDir::Ready(user);
    }
    // The Python version kept everything in /usr/share/davell.
    match std::fs::metadata(Paths::new(LEGACY_DIR).cert()) {
        Ok(_) => match std::fs::File::open(Paths::new(LEGACY_DIR).cert()) {
            Ok(_) => DataDir::Ready(LEGACY_DIR.into()),
            Err(_) => DataDir::LegacyNoAccess,
        },
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => DataDir::LegacyNoAccess,
        Err(_) => DataDir::Ready(user),
    }
}

fn fail(msg: impl AsRef<str>) -> ! {
    eprintln!("{} {}", ui::red("✗"), msg.as_ref());
    std::process::exit(1)
}

fn main() {
    let args = parse_args().unwrap_or_else(|e| fail(e));
    ui::init(args.no_color);

    let legacy_no_access = || -> ! {
        fail(format!(
            "Found your data from the old Davell in {LEGACY_DIR}, but it belongs to root.\n  \
             Either run Davell as root:   sudo davell\n  \
             or move it to your account:  sudo cp -a {LEGACY_DIR} {u} && sudo chown -R $USER: {u}",
            u = user_data_dir().display()
        ))
    };
    let root = match find_data_dir(args.data_dir) {
        DataDir::Ready(d) => d,
        DataDir::LegacyNoAccess => legacy_no_access(),
    };
    let paths = Paths::new(&root);
    let cant_use = |e: std::io::Error| -> ! {
        if e.kind() == std::io::ErrorKind::PermissionDenied && root == std::path::Path::new(LEGACY_DIR) {
            legacy_no_access();
        }
        fail(format!("can't use the folder {}: {e}", root.display()))
    };

    // One Davell per data folder (two would fight over the same Tor address).
    if let Err(e) = paths.create_dirs() {
        cant_use(e);
    }
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(root.join("davell.lock"));
    let _lock = match lock {
        Ok(f) => match f.try_lock() {
            Ok(()) => f,
            Err(_) => fail("Davell is already running (in another window?). Close it first."),
        },
        Err(e) => cant_use(e),
    };

    let first_run = !paths.exists();
    let unlocked = if first_run { setup(&paths) } else { login(&paths) };

    // Davell listens on a random local port; Tor forwards our .onion to it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| fail(format!("can't open a local port: {e}")));
    let service_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);

    let tor = start_tor(&paths, service_port);
    let Some(my_id) = tor::hostname(&paths).as_deref().and_then(ids::id_from_onion) else {
        fail("Tor didn't create your address. Try restarting Davell.");
    };

    let (app, report) = App::new(paths, unlocked, my_id, tor.socks, Box::new(cli::show_event));
    if report.skipped_entries > 0 {
        ui::warn(format!("{} damaged entries in your friends or requests were skipped.", report.skipped_entries));
    }
    let session = cli::Session { app: Arc::new(app), tor, first_run, listener };
    if let Err(e) = cli::run(session) {
        fail(e);
    }
}

fn setup(paths: &Paths) -> Unlocked {
    println!();
    println!("{}", bold("Welcome to Davell - private messages over Tor."));
    println!("Let's set you up. It only takes a minute.");
    println!();
    let name = loop {
        let Some(input) = ui::read_line(&format!("{} ", bold("What name should your friends see?"))) else { std::process::exit(0) };
        match clean_name(&input) {
            Some(n) => break n,
            None if input.trim().is_empty() => println!("  Please type a name (you can change it later)."),
            None => println!("  That name is too long - 50 characters at most."),
        }
    };
    println!();
    println!("Now choose a password. It encrypts your data on this computer.");
    println!("{}", dim("Use at least 8 characters. If you forget it, it can't be recovered."));
    let password = loop {
        let Some(pw) = ui::read_password("Password: ") else { std::process::exit(0) };
        if pw.chars().count() < storage::MIN_PASSWORD_CHARS {
            println!("  Too short - use at least {} characters.", storage::MIN_PASSWORD_CHARS);
            continue;
        }
        let Some(again) = ui::read_password("Type it again: ") else { std::process::exit(0) };
        if *again != *pw {
            println!("  The passwords didn't match. Let's try again.");
            continue;
        }
        break pw;
    };
    println!();
    println!("{}", dim("Creating your identity…"));
    match storage::create(paths, &password, &name) {
        Ok((vault, identity)) => {
            let mut personal = serde_json::Map::new();
            personal.insert("name".into(), serde_json::Value::String(name));
            Unlocked { vault, identity, data: vec![(paths.personal(), personal)], upgraded: 0, unreadable: vec![] }
        }
        Err(e) => fail(format!("couldn't create your identity: {e}")),
    }
}

fn login(paths: &Paths) -> Unlocked {
    println!("{}", bold("Davell"));
    for attempt in 1..=3 {
        let Some(pw) = ui::read_password("Password: ") else { std::process::exit(0) };
        match storage::unlock(paths, &pw) {
            Ok(u) => {
                if u.upgraded > 0 {
                    ui::ok(format!("Upgraded {} file(s) from the old version to stronger encryption.", u.upgraded));
                }
                for f in &u.unreadable {
                    ui::warn(format!("Couldn't read {} - it was set aside, not deleted.", f.display()));
                }
                return u;
            }
            Err(StorageError::WrongPassword) if attempt < 3 => {
                let left = 3 - attempt;
                println!("  {} {left} {} left.", ui::red("Wrong password."), if left == 1 { "try" } else { "tries" });
            }
            Err(StorageError::WrongPassword) => fail("Wrong password."),
            Err(e) => fail(format!("couldn't open your data: {e}")),
        }
    }
    unreachable!()
}

fn start_tor(paths: &Paths, service_port: u16) -> tor::Tor {
    let tty = std::io::stdout().is_terminal();
    let mut last_shown = 0u8;
    let result = tor::start(paths, service_port, |pct, summary| {
        if tty {
            let filled = (pct as usize) / 5;
            let bar = format!("{}{}", "█".repeat(filled), "░".repeat(20 - filled.min(20)));
            let mut summary: String = davell::text::sanitize_line(summary).chars().take(40).collect();
            if pct >= 100 {
                summary = "connected".into();
            }
            print!("\r\x1b[2K  Connecting to Tor {} {pct:>3}%  {}", cyan(&bar), dim(&summary));
            let _ = std::io::stdout().flush();
        } else if pct >= last_shown + 25 || pct == 100 {
            println!("Connecting to Tor: {pct}%");
            last_shown = pct;
        }
    });
    if tty {
        println!();
    }
    result.unwrap_or_else(|e| fail(format!("Couldn't start Tor: {e}")))
}
