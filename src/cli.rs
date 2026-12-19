//! The interactive command line.

use crate::ui::{self, bold, cyan, dim, magenta, pad};
use davell::app::{App, BlockReason, Event, State};
use davell::peer::{self, AnswerOutcome, PeerError, RequestOutcome};
use davell::text::{clean_name, levenshtein, sanitize_line};
use davell::{ids, storage, tor::Tor};
use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::MemHistory;
use rustyline::validate::Validator;
use rustyline::{CompletionType, Config, Context, Editor};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};

#[derive(Clone, Copy, PartialEq)]
enum Who {
    Nobody,
    Friend,
    Request,
}

struct Command {
    name: &'static str,
    aliases: &'static [&'static str],
    args: &'static str,
    help: &'static str,
    group: &'static str,
    who: Who,
}

const COMMANDS: &[Command] = &[
    Command { name: "add", aliases: &[], args: "<ID>", help: "send a friend request", group: "Friends", who: Who::Nobody },
    Command { name: "requests", aliases: &["req"], args: "", help: "see friend requests", group: "Friends", who: Who::Nobody },
    Command { name: "accept", aliases: &[], args: "<who>", help: "accept a friend request", group: "Friends", who: Who::Request },
    Command { name: "decline", aliases: &["reject"], args: "<who>", help: "decline a friend request", group: "Friends", who: Who::Request },
    Command { name: "friends", aliases: &["list", "ls", "contacts"], args: "", help: "list your friends", group: "Friends", who: Who::Nobody },
    Command { name: "rename", aliases: &[], args: "<who> <name>", help: "give a friend another name (only you see it)", group: "Friends", who: Who::Friend },
    Command { name: "remove", aliases: &["delete", "rm"], args: "<who>", help: "remove a friend", group: "Friends", who: Who::Friend },
    Command { name: "msg", aliases: &["m", "send", "message"], args: "<who> <text>", help: "send a message", group: "Messages", who: Who::Friend },
    Command { name: "chat", aliases: &["c", "talk"], args: "<who>", help: "chat mode: just type to send, /back to leave", group: "Messages", who: Who::Friend },
    Command { name: "back", aliases: &["leave"], args: "", help: "leave chat mode", group: "Messages", who: Who::Nobody },
    Command { name: "me", aliases: &["id", "whoami", "info"], args: "", help: "show your name and your ID", group: "You", who: Who::Nobody },
    Command { name: "name", aliases: &[], args: "<new name>", help: "change the name friends see", group: "You", who: Who::Nobody },
    Command { name: "password", aliases: &["passwd"], args: "", help: "change your password", group: "You", who: Who::Nobody },
    Command { name: "status", aliases: &[], args: "", help: "connection status", group: "Other", who: Who::Nobody },
    Command { name: "backup", aliases: &[], args: "[folder]", help: "save a copy of your identity and friends", group: "Other", who: Who::Nobody },
    Command { name: "clear", aliases: &["cls"], args: "", help: "clear the screen", group: "Other", who: Who::Nobody },
    Command { name: "help", aliases: &["h", "?"], args: "", help: "show this help", group: "Other", who: Who::Nobody },
    Command { name: "quit", aliases: &["exit", "q", "bye"], args: "", help: "close Davell", group: "Other", who: Who::Nobody },
];

fn find_command(word: &str) -> Option<&'static Command> {
    let w = word.to_lowercase();
    COMMANDS.iter().find(|c| c.name == w || c.aliases.contains(&w.as_str()))
}

// ---------------------------------------------------------------- shared UI state

static APP: OnceLock<Weak<App>> = OnceLock::new();
static CHAT: Mutex<Option<String>> = Mutex::new(None);
static HINTED_REPLY: Mutex<bool> = Mutex::new(false);

fn current_chat() -> Option<String> {
    CHAT.lock().unwrap().clone()
}

fn app() -> Option<Arc<App>> {
    APP.get().and_then(Weak::upgrade)
}

/// The name to type to address someone: their first name word, lowercase.
fn handle_for(st: &State, id: &str) -> String {
    let name = st.friend_name(id);
    let first = name.split_whitespace().next().unwrap_or("").to_lowercase();
    if first.is_empty() || first.contains('…') { id.chars().take(8).collect() } else { first }
}

pub fn show_event(event: Event) {
    let Some(app) = app() else { return };
    match event {
        Event::Message { from_id, from_name, text } => {
            let name = cyan(&bold(&format!("{}:", sanitize_line(&from_name))));
            if current_chat().as_deref() == Some(from_id.as_str()) {
                ui::say(format!("{name} {text}"));
            } else {
                let time = chrono::Local::now().format("%H:%M").to_string();
                ui::say(format!("{} {name} {text}", dim(&time)));
                let mut hinted = HINTED_REPLY.lock().unwrap();
                if !*hinted {
                    *hinted = true;
                    let who = handle_for(&app.state.lock().unwrap(), &from_id);
                    ui::hint(format!("  Reply with: msg {who} <text>   or open a chat: chat {who}"));
                }
            }
        }
        Event::FriendRequest { id, name } => {
            let n = app.state.lock().unwrap().requests_sorted().iter().position(|(k, _)| *k == id).map(|i| i + 1).unwrap_or(1);
            ui::say(format!("{} {} wants to be your friend. {}", magenta("★"), bold(&name), dim(&format!("Type: accept {n}   or   decline {n}"))));
        }
        Event::RequestAccepted { id, name } => {
            let who = handle_for(&app.state.lock().unwrap(), &id);
            ui::ok(format!("{} accepted your friend request! Say hi: msg {who} hi", bold(&name)));
        }
        Event::RequestDeclined { name, .. } => ui::say(format!("{name} declined your friend request.")),
        Event::Blocked { claimed_id, claimed_name, reason } => {
            let st = app.state.lock().unwrap();
            let friend = st.friends.contains_key(&claimed_id).then(|| st.friend_name(&claimed_id));
            let short = ids::short(&claimed_id);
            ui::warn(match (reason, friend) {
                (BlockReason::WrongKey, Some(f)) => format!(
                    "Blocked a message pretending to be {f}! It came from a different key - someone may be impersonating them."
                ),
                (BlockReason::KeyNotVerified, Some(f)) => format!(
                    "Blocked a message from {f}: their key isn't verified yet. Send them a message first, then they can write to you."
                ),
                (BlockReason::UnexpectedAnswer, _) => {
                    format!("Ignored a friend-request answer claiming to be from {short}: you never sent them a request, or it wasn't really them.")
                }
                _ => format!(
                    "Blocked a message from someone who isn't your friend ({}, {short}).",
                    claimed_name.unwrap_or_else(|| "no name".into())
                ),
            });
        }
        Event::RequestDropped { .. } => {
            ui::warn("A friend request was dropped: 50 requests are already waiting. Clean up with: requests");
        }
    }
}

// ---------------------------------------------------------------- resolving <who>

/// Find a friend (or request) from what the user typed: a list number, a
/// name (or its start), or the start of an ID. Names with spaces work
/// without quotes. Returns the ID and the rest of the line.
fn resolve<'a>(st: &State, input: &'a str, kind: Who) -> Result<(String, &'a str), String> {
    let list: Vec<(String, String)> = match kind {
        Who::Request => st.requests_sorted().into_iter().map(|(id, r)| (id, r.name)).collect(),
        _ => st.friends_sorted().into_iter().map(|(id, f)| (id, f.name)).collect(),
    };
    let input = input.trim_start();
    if list.is_empty() {
        return Err(match kind {
            Who::Request => "No friend requests are waiting.".into(),
            _ => "You don't have any friends yet. Add one with: add <their ID>".into(),
        });
    }

    // Quoted name: "Bob Smith" hello
    if let Some(rest) = input.strip_prefix('"')
        && let Some(end) = rest.find('"') {
            let (q, after) = (&rest[..end], &rest[end + 1..]);
            return pick(&list, q, kind).map(|id| (id, after.trim_start()));
        }
    // Longest run of words that is exactly a name: msg Bob Smith hello
    let words: Vec<(usize, &str)> = input.split_whitespace().map(|w| (w.as_ptr() as usize - input.as_ptr() as usize, w)).collect();
    for k in (2..=words.len().min(6)).rev() {
        let end = words[k - 1].0 + words[k - 1].1.len();
        let candidate = &input[..end];
        let matches: Vec<_> = list.iter().filter(|(_, n)| n.to_lowercase() == candidate.to_lowercase()).collect();
        if matches.len() == 1 {
            return Ok((matches[0].0.clone(), input[end..].trim_start()));
        }
    }
    let first = words.first().map(|w| w.1).unwrap_or("");
    let rest = input[first.len()..].trim_start();
    pick(&list, first, kind).map(|id| (id, rest))
}

fn pick(list: &[(String, String)], q: &str, kind: Who) -> Result<String, String> {
    let what = if kind == Who::Request { "request" } else { "friend" };
    let list_cmd = if kind == Who::Request { "requests" } else { "friends" };
    if q.is_empty() {
        return Err(format!("Who? Give a name or a number from `{list_cmd}`."));
    }
    if let Ok(n) = q.parse::<usize>() {
        return match list.get(n.wrapping_sub(1)) {
            Some((id, _)) => Ok(id.clone()),
            None => Err(format!("There is no {what} number {n}. Pick 1 to {}.", list.len())),
        };
    }
    let ql = q.to_lowercase();
    type Test<'a> = Box<dyn Fn(&(String, String)) -> bool + 'a>;
    let tries: [Test; 4] = [
        Box::new(|(id, _)| id == q),
        Box::new(|(_, n)| n.to_lowercase() == ql),
        Box::new(|(_, n)| n.to_lowercase().starts_with(&ql) || n.to_lowercase().split_whitespace().any(|w| w.starts_with(&ql))),
        Box::new(|(id, _)| q.len() >= 4 && id.starts_with(q)),
    ];
    for t in tries.iter() {
        let m: Vec<(usize, &(String, String))> = list.iter().enumerate().filter(|(_, e)| t(e)).collect();
        match m.len() {
            0 => continue,
            1 => return Ok(m[0].1.0.clone()),
            _ => {
                let names: Vec<String> = m.iter().map(|(i, (id, n))| format!("{} = {} ({})", i + 1, n, ids::short(id))).collect();
                return Err(format!("\"{q}\" could be several people: {}. Use the number instead.", names.join(", ")));
            }
        }
    }
    Err(format!("No {what} called \"{q}\". Type `{list_cmd}` to see the list."))
}

// ---------------------------------------------------------------- tab completion

struct Helper {
    app: Arc<App>,
}

impl Completer for Helper {
    type Candidate = Pair;

    fn complete(&self, line: &str, pos: usize, _ctx: &Context<'_>) -> rustyline::Result<(usize, Vec<Pair>)> {
        let before = &line[..pos];
        let (offset, text) = match before.strip_prefix('/') {
            Some(t) => (1, t),
            None if current_chat().is_some() => return Ok((0, vec![])),
            None => (0, before),
        };
        let Some(space) = text.find(' ') else {
            let mut v: Vec<Pair> = COMMANDS
                .iter()
                .filter(|c| c.name.starts_with(&text.to_lowercase()))
                .map(|c| Pair { display: c.name.into(), replacement: format!("{} ", c.name) })
                .collect();
            v.sort_by(|a, b| a.display.cmp(&b.display));
            return Ok((offset, v));
        };
        let Some(cmd) = find_command(&text[..space]) else { return Ok((0, vec![])) };
        let arg = &text[space + 1..];
        if cmd.who == Who::Nobody || arg.contains(' ') {
            return Ok((0, vec![]));
        }
        let st = self.app.state.lock().unwrap();
        let names: Vec<String> = match cmd.who {
            Who::Request => st.requests_sorted().into_iter().map(|(_, r)| r.name).collect(),
            _ => st.friends_sorted().into_iter().map(|(_, f)| f.name).collect(),
        };
        let al = arg.to_lowercase();
        let v = names
            .into_iter()
            .filter(|n| n.to_lowercase().starts_with(&al))
            .map(|n| {
                let replacement = if n.contains(' ') { format!("\"{n}\" ") } else { format!("{} ", n.to_lowercase()) };
                Pair { display: n, replacement }
            })
            .collect();
        Ok((offset + space + 1, v))
    }
}

impl Hinter for Helper {
    type Hint = String;
}
impl Highlighter for Helper {}
impl Validator for Helper {}
impl rustyline::Helper for Helper {}

// ---------------------------------------------------------------- the loop

pub struct Session {
    pub app: Arc<App>,
    pub tor: Tor,
    pub first_run: bool,
    pub listener: TcpListener,
}

enum Flow {
    Continue,
    Quit,
}

pub fn run(session: Session) -> Result<(), String> {
    let Session { app, mut tor, first_run, listener } = session;
    let _ = APP.set(Arc::downgrade(&app));

    let config = Config::builder().completion_type(CompletionType::List).auto_add_history(false).build();
    let mut rl: Editor<Helper, MemHistory> =
        Editor::with_history(config, MemHistory::new()).map_err(|e| format!("can't start the command line: {e}"))?;
    rl.set_helper(Some(Helper { app: app.clone() }));
    if let Ok(p) = rl.create_external_printer() {
        ui::set_printer(Box::new(p));
    }

    let a = app.clone();
    std::thread::spawn(move || davell::server::serve(a, listener));

    welcome(&app, first_run);

    loop {
        let (raw, styled) = match current_chat() {
            Some(id) => {
                let name = app.state.lock().unwrap().friend_name(&id);
                (format!("{name}> "), cyan(&format!("{name}> ")))
            }
            None => ("davell> ".to_string(), bold("davell> ")),
        };
        match rl.readline(&(raw.as_str(), styled.as_str())) {
            Ok(line) => {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let _ = rl.add_history_entry(line);
                if let Some(friend) = current_chat()
                    && !line.starts_with('/') {
                        send_in_background(&app, friend, line.to_string(), true);
                        continue;
                    }
                let line = line.strip_prefix('/').unwrap_or(line);
                if let Flow::Quit = dispatch(&app, &mut tor, &mut rl, line) {
                    break;
                }
            }
            Err(ReadlineError::Interrupted) => {
                if current_chat().is_some() {
                    leave_chat();
                } else {
                    ui::hint("(Press Ctrl+D or type quit to close Davell.)");
                }
            }
            Err(ReadlineError::Eof) => break,
            Err(e) => return Err(format!("command line error: {e}")),
        }
    }
    ui::say(dim("Closing Davell and stopping Tor… bye!"));
    drop(tor);
    Ok(())
}

fn welcome(app: &App, first_run: bool) {
    let st = app.state.lock().unwrap();
    ui::blank();
    if first_run {
        ui::ok(format!("All set, {}! This is your Davell ID:", bold(&st.my_name)));
        ui::blank();
        ui::say(format!("    {}", bold(&app.my_id)));
        ui::blank();
        ui::say("Send it to your friends so they can add you. To add a friend, type:");
        ui::say(format!("    {}", cyan("add <their ID>")));
        ui::blank();
        ui::hint("Note: for the first minute or two your friends may not reach you yet - Tor is still announcing your address.");
    } else {
        ui::ok(format!("Welcome back, {}!", bold(&st.my_name)));
        let n = st.pending.len();
        if n > 0 {
            ui::say(format!("{} You have {n} friend request{} waiting - type: requests", magenta("★"), if n == 1 { "" } else { "s" }));
        }
        let unverified = st.friends.values().filter(|f| f.public_key.is_empty()).count();
        if unverified > 0 {
            ui::hint(format!(
                "{unverified} friend(s) from the old version aren't verified yet. Messages from them are blocked until you send them one message."
            ));
        }
    }
    ui::hint("Type help to see what you can do. Tab completes commands and names.");
    ui::blank();
}

fn dispatch(app: &Arc<App>, tor: &mut Tor, rl: &mut Editor<Helper, MemHistory>, line: &str) -> Flow {
    let (word, rest) = match line.split_once(char::is_whitespace) {
        Some((w, r)) => (w, r.trim()),
        None => (line, ""),
    };
    let Some(cmd) = find_command(word) else {
        unknown(app, word, rest);
        return Flow::Continue;
    };
    match cmd.name {
        "add" => add(app, rest),
        "requests" => requests(app),
        "accept" => answer(app, rest, true),
        "decline" => answer(app, rest, false),
        "friends" => friends(app),
        "rename" => rename(app, rest),
        "remove" => remove(app, rl, rest),
        "msg" => msg(app, rest),
        "chat" => chat(app, rest),
        "back" => leave_chat(),
        "me" => me(app),
        "name" => change_name(app, rest),
        "password" => change_password(app),
        "status" => status(app, tor),
        "backup" => backup(app, rest),
        "clear" => {
            print!("\x1b[2J\x1b[H");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        "help" => help(),
        "quit" => return Flow::Quit,
        _ => {}
    }
    Flow::Continue
}

fn unknown(app: &App, word: &str, rest: &str) {
    let w = word.to_lowercase();
    let st = app.state.lock().unwrap();
    if !st.friends.is_empty() && resolve(&st, word, Who::Friend).is_ok() {
        ui::say(format!("To send a message, type: {}", cyan(&format!("msg {word} {}", if rest.is_empty() { "<text>" } else { rest }))));
        return;
    }
    let wr = w.as_str();
    let best = COMMANDS
        .iter()
        .flat_map(|c| std::iter::once(c.name).chain(c.aliases.iter().copied()).map(move |n| (c.name, levenshtein(wr, n))))
        .min_by_key(|(_, d)| *d);
    match best {
        Some((name, d)) if d <= 2 && w.len() > 1 => ui::say(format!("Unknown command \"{word}\". Did you mean {}?", cyan(name))),
        _ => ui::say(format!("Unknown command \"{word}\". Type {} to see all commands.", cyan("help"))),
    }
}

fn help() {
    ui::blank();
    let mut group = "";
    for c in COMMANDS {
        if c.group != group {
            if !group.is_empty() {
                ui::blank();
            }
            group = c.group;
            ui::say(bold(group));
        }
        let usage = if c.args.is_empty() { c.name.to_string() } else { format!("{} {}", c.name, c.args) };
        ui::say(format!("  {} {}", cyan(&pad(&usage, 22)), c.help));
    }
    ui::blank();
    ui::hint("<who> is a friend's name, their number from the list, or the start of their ID.");
    ui::hint("In chat mode, start a line with / to run a command, e.g. /friends");
    ui::blank();
}

fn me(app: &App) {
    let st = app.state.lock().unwrap();
    ui::say(format!("  {}  {}", dim("Name"), bold(&st.my_name)));
    ui::say(format!("  {}    {}", dim("ID"), bold(&app.my_id)));
    ui::hint("  Give your ID to friends so they can add you (they type: add <your ID>).");
}

fn add(app: &Arc<App>, rest: &str) {
    if rest.is_empty() {
        ui::say(format!("Usage: {}", cyan("add <their ID>")));
        ui::hint("Ask your friend for their Davell ID - they can see it by typing: me");
        return;
    }
    let id = match ids::parse_user_id(rest) {
        Ok(id) => id,
        Err(e) => return ui::err(format!("That ID doesn't look right: {e}.")),
    };
    {
        let st = app.state.lock().unwrap();
        if id == app.my_id {
            return ui::say("That's your own ID :) Give it to a friend, and add theirs.");
        }
        if st.friends.contains_key(&id) {
            return ui::say(format!("{} is already your friend.", st.friend_name(&id)));
        }
        if st.pending.contains_key(&id) {
            drop(st);
            ui::say("They already sent you a friend request - accepting it.");
            return answer_id(app, id, true);
        }
    }
    ui::hint(format!("Sending a friend request to {}… (over Tor this can take up to a minute)", ids::short(&id)));
    let app = app.clone();
    std::thread::spawn(move || match peer::send_friend_request(&app, &id) {
        Ok(RequestOutcome::Sent) => ui::ok(format!("Friend request sent to {}. You'll see a message here when they accept.", ids::short(&id))),
        Ok(RequestOutcome::AlreadyFriendsOnTheirSide) => ui::warn(format!(
            "{} already has you as a friend, but you don't have them. Ask them to remove you and add you again.",
            ids::short(&id)
        )),
        Err(e) => ui::err(format!("Couldn't send the friend request: {e}.")),
    });
}

fn requests(app: &App) {
    let st = app.state.lock().unwrap();
    let list = st.requests_sorted();
    if list.is_empty() {
        ui::say("No friend requests are waiting for you.");
    } else {
        ui::say(bold(&format!("Friend requests for you ({})", list.len())));
        for (i, (id, r)) in list.iter().enumerate() {
            ui::say(format!("  {:>2}  {}{}  {}", i + 1, pad(&sanitize_line(&r.name), 18), dim(&ids::short(id)), dim(&ui::ago(r.timestamp))));
        }
        ui::hint("  Answer with: accept 1   or   decline 1");
    }
    if !st.sent.is_empty() {
        ui::blank();
        ui::say(bold("Waiting for an answer"));
        for (id, s) in &st.sent {
            ui::say(format!("      {}  {}", dim(&ids::short(id)), dim(&format!("sent {}", ui::ago(s.timestamp)))));
        }
    }
}

fn answer(app: &Arc<App>, rest: &str, accept: bool) {
    let id = {
        let st = app.state.lock().unwrap();
        match resolve(&st, rest, Who::Request) {
            Ok((id, _)) => id,
            Err(e) => return ui::say(e),
        }
    };
    answer_id(app, id, accept);
}

fn answer_id(app: &Arc<App>, id: String, accept: bool) {
    let name = app.state.lock().unwrap().pending.get(&id).map(|r| sanitize_line(&r.name)).unwrap_or_default();
    if accept {
        ui::hint(format!("Accepting {name}… (checking it's really them - they need to be online)"));
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let who = name.split_whitespace().next().unwrap_or("").to_lowercase();
        match peer::answer_request(&app, &id, accept) {
            Ok(AnswerOutcome::Accepted) => ui::ok(format!("{} is now your friend! Say hi: msg {who} hi", bold(&name))),
            Ok(AnswerOutcome::Declined) => ui::ok(format!("Declined {name}'s request.")),
            Ok(AnswerOutcome::DeclinedQuietly) => ui::ok(format!("Declined {name}'s request. (They're offline, so they weren't told.)")),
            Err(PeerError::KeyMismatch) => ui::warn(format!(
                "This request is NOT really from {name}'s ID: the owner of that ID uses a different key. \
                 Someone may be impersonating them. You can remove it with: decline {who}"
            )),
            Err(PeerError::Offline | PeerError::Timeout | PeerError::NotRunning) => ui::err(format!(
                "Couldn't reach {name} right now. Accepting needs them to be online - try again later."
            )),
            Err(e) => ui::err(format!("Couldn't answer the request: {e}.")),
        }
    });
}

fn friends(app: &App) {
    let st = app.state.lock().unwrap();
    let list = st.friends_sorted();
    if list.is_empty() {
        ui::say("You don't have any friends yet.");
        ui::hint("Add someone with: add <their ID>   (they can find their ID with: me)");
        return;
    }
    ui::say(bold(&format!("Your friends ({})", list.len())));
    for (i, (id, f)) in list.iter().enumerate() {
        let note = if f.public_key.is_empty() { dim("  not verified yet - send them a message") } else { String::new() };
        ui::say(format!("  {:>2}  {}{}{note}", i + 1, pad(&sanitize_line(&st.friend_name(id)), 18), dim(&ids::short(id))));
    }
    ui::hint("  Write with: msg 1 <text>   or open a chat: chat 1");
}

fn rename(app: &App, rest: &str) {
    let mut st = app.state.lock().unwrap();
    let (id, new_name) = match resolve(&st, rest, Who::Friend) {
        Ok(r) => r,
        Err(e) => return ui::say(e),
    };
    let Some(new_name) = clean_name(new_name.trim_matches('"')) else {
        return ui::say(format!("Usage: {}   (names can have up to 50 characters)", cyan("rename <who> <new name>")));
    };
    let old = st.friend_name(&id);
    if let Some(f) = st.friends.get_mut(&id) {
        f.name = new_name.clone();
    }
    match app.save_friends(&st) {
        Ok(()) => ui::ok(format!("{old} is now called {new_name} (only you see this name).")),
        Err(e) => ui::err(format!("Couldn't save: {e}")),
    }
}

fn remove(app: &App, rl: &mut Editor<Helper, MemHistory>, rest: &str) {
    let (id, name) = {
        let st = app.state.lock().unwrap();
        match resolve(&st, rest, Who::Friend) {
            Ok((id, _)) => {
                let name = st.friend_name(&id);
                (id, name)
            }
            Err(e) => return ui::say(e),
        }
    };
    let answer = rl.readline(&format!("Remove {name} from your friends? [y/N] ")).unwrap_or_default();
    if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
        return ui::say("Nothing changed.");
    }
    let mut st = app.state.lock().unwrap();
    st.friends.remove(&id);
    st.history.remove(&id);
    if current_chat().as_deref() == Some(id.as_str()) {
        *CHAT.lock().unwrap() = None;
    }
    match app.save_friends(&st) {
        Ok(()) => ui::ok(format!("Removed {name}.")),
        Err(e) => ui::err(format!("Couldn't save: {e}")),
    }
}

fn msg(app: &Arc<App>, rest: &str) {
    let (id, text) = {
        let st = app.state.lock().unwrap();
        match resolve(&st, rest, Who::Friend) {
            Ok((id, text)) => (id, text.to_string()),
            Err(e) => return ui::say(e),
        }
    };
    if text.is_empty() {
        return open_chat(app, id);
    }
    send_in_background(app, id, text, false);
}

fn send_in_background(app: &Arc<App>, friend_id: String, text: String, in_chat: bool) {
    let name = app.state.lock().unwrap().friend_name(&friend_id);
    if !in_chat {
        ui::hint(format!("Sending to {name}…"));
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let lock = app.send_lock(&friend_id);
        let _order = lock.lock().unwrap();
        match peer::send_message(&app, &friend_id, &text) {
            Ok(()) if in_chat => ui::hint("  ✓ delivered"),
            Ok(()) => ui::ok(format!("Delivered to {name}.")),
            Err(e) => {
                let preview: String = text.chars().take(30).collect();
                let more = if text.chars().count() > 30 { "…" } else { "" };
                ui::err(format!("Not delivered to {name} (\"{preview}{more}\"): {e}."));
            }
        }
    });
}

fn chat(app: &Arc<App>, rest: &str) {
    let id = {
        let st = app.state.lock().unwrap();
        match resolve(&st, rest, Who::Friend) {
            Ok((id, _)) => id,
            Err(e) => return ui::say(e),
        }
    };
    open_chat(app, id);
}

fn open_chat(app: &App, id: String) {
    let st = app.state.lock().unwrap();
    let name = st.friend_name(&id);
    ui::blank();
    ui::say(format!("Chatting with {}. Just type to send. {}", bold(&name), dim("/back to leave, /help for commands")));
    if let Some(h) = st.history.get(&id) {
        for line in h.iter().rev().take(15).rev() {
            let who = if line.from_me { dim("you:") } else { cyan(&bold(&format!("{name}:"))) };
            ui::say(format!("{} {who} {}", dim(&line.time.format("%H:%M").to_string()), davell::text::sanitize_message(&line.text)));
        }
    }
    *CHAT.lock().unwrap() = Some(id);
}

fn leave_chat() {
    if CHAT.lock().unwrap().take().is_some() {
        ui::hint("Left the chat.");
    }
}

fn change_name(app: &App, rest: &str) {
    let mut st = app.state.lock().unwrap();
    if rest.is_empty() {
        return ui::say(format!("Your name is {}. Change it with: {}", bold(&st.my_name), cyan("name <new name>")));
    }
    let Some(new_name) = clean_name(rest.trim_matches('"')) else {
        return ui::say("Names can have 1 to 50 characters.");
    };
    let old = std::mem::replace(&mut st.my_name, new_name.clone());
    match app.save_personal(&st) {
        Ok(()) => {
            ui::ok(format!("Your name is now {}.", bold(&new_name)));
            ui::hint("Friends who already added you keep the name they have for you.");
        }
        Err(e) => {
            st.my_name = old;
            ui::err(format!("Couldn't save: {e}"));
        }
    }
}

fn change_password(app: &App) {
    let Some(current) = ui::read_password("Current password: ") else { return };
    if !app.check_password(&current) {
        return ui::err("That's not your current password.");
    }
    let Some(new) = ui::read_password("New password (8+ characters): ") else { return };
    if new.chars().count() < storage::MIN_PASSWORD_CHARS {
        return ui::err("Too short - use at least 8 characters. Nothing changed.");
    }
    let Some(again) = ui::read_password("New password again: ") else { return };
    if *again != *new {
        return ui::err("The passwords didn't match. Nothing changed.");
    }
    ui::hint("Re-encrypting your data…");
    match app.change_password(&new) {
        Ok(()) => ui::ok("Password changed."),
        Err(e) => ui::err(format!("Password not changed: {e}")),
    }
}

fn status(app: &App, tor: &mut Tor) {
    let tor_state = if !tor.is_running() {
        ui::red("not running - restart Davell")
    } else {
        match tor.progress() {
            Some((100, _)) => ui::green("connected"),
            Some((p, s)) => format!("connecting {p}% ({s})"),
            None => ui::yellow("not responding"),
        }
    };
    let st = app.state.lock().unwrap();
    ui::say(format!("  {}  {tor_state}", dim("Tor      ")));
    ui::say(format!("  {}  {}", dim("Your ID  "), app.my_id));
    ui::say(format!("  {}  {}", dim("Friends  "), st.friends.len()));
    ui::say(format!("  {}  {} waiting for you, {} sent", dim("Requests "), st.pending.len(), st.sent.len()));
    ui::say(format!("  {}  {}", dim("Data     "), app.paths.root.display()));
}

fn backup(app: &App, rest: &str) {
    let dest = if rest.is_empty() {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        home.join(format!("davell-backup-{}", chrono::Local::now().format("%Y-%m-%d_%H%M")))
    } else {
        PathBuf::from(rest.trim_matches('"'))
    };
    if dest.exists() && std::fs::read_dir(&dest).map(|mut d| d.next().is_some()).unwrap_or(true) {
        return ui::err(format!("{} already exists and isn't empty. Choose another folder: backup <folder>", dest.display()));
    }
    let _guard = app.state.lock().unwrap(); // no writes while copying
    let paths = &app.paths;
    let mut files = vec![paths.cert()];
    files.extend(paths.data_files());
    for f in ["hostname", "hs_ed25519_public_key", "hs_ed25519_secret_key"] {
        files.push(paths.hidden_service().join(f));
    }
    let mut copied = 0;
    for src in files.iter().filter(|f| f.exists()) {
        let rel = src.strip_prefix(&paths.root).unwrap_or(src);
        let target = dest.join(rel);
        let result = target
            .parent()
            .map(storage::make_private_dir)
            .unwrap_or(Ok(()))
            .and_then(|_| std::fs::read(src))
            .and_then(|data| storage::atomic_write(&target, &data));
        match result {
            Ok(()) => copied += 1,
            Err(e) => return ui::err(format!("Backup failed at {}: {e}", src.display())),
        }
    }
    let _ = storage::make_private_dir(&dest);
    ui::ok(format!("Backup saved to {} ({copied} files).", dest.display()));
    ui::warn("It contains the keys of your Tor address. Keep it somewhere safe (for example an encrypted USB stick).");
    ui::hint(format!("To restore it, copy the folder's contents back to {}.", paths.root.display()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use davell::app::Friend;

    fn state() -> State {
        let mut st = State::default();
        for (id, name) in [("A".repeat(47), "Bob Smith"), ("B".repeat(47), "Bobby"), ("C".repeat(47), "Carol")] {
            st.friends.insert(id, Friend { name: name.into(), public_key: String::new(), added: 0.0, verified: true, extra: Default::default() });
        }
        st
    }

    #[test]
    fn resolves_names_numbers_and_ids() {
        let st = state();
        let id = |c: &str| c.repeat(47);
        assert_eq!(resolve(&st, "carol hi there", Who::Friend).unwrap(), (id("C"), "hi there"));
        assert_eq!(resolve(&st, "Bob Smith hello", Who::Friend).unwrap(), (id("A"), "hello"));
        assert_eq!(resolve(&st, "\"bob smith\" hello", Who::Friend).unwrap(), (id("A"), "hello"));
        assert_eq!(resolve(&st, "2 yo", Who::Friend).unwrap(), (id("B"), "yo"));
        assert_eq!(resolve(&st, "bobby", Who::Friend).unwrap(), (id("B"), ""));
        assert_eq!(resolve(&st, "smith x", Who::Friend).unwrap(), (id("A"), "x"));
        assert_eq!(resolve(&st, "CCCC hey", Who::Friend).unwrap(), (id("C"), "hey"));
        assert!(resolve(&st, "bob hi", Who::Friend).unwrap_err().contains("several"));
        assert!(resolve(&st, "9 hi", Who::Friend).unwrap_err().contains("Pick 1 to 3"));
        assert!(resolve(&st, "dave hi", Who::Friend).unwrap_err().contains("No friend"));
        assert!(resolve(&st, "1", Who::Request).unwrap_err().contains("No friend requests"));
    }
}
