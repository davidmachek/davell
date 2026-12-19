# Davell (Rust)

Private, peer-to-peer messages over Tor, in a simple command line.
A rewrite of the Python Davell. It speaks the same protocol and reads the same
data, so Rust and Python users can message each other.

## Build

You need Rust (`cargo`) and Tor installed (`tor` on your `PATH`).

```sh
cargo build --release
./target/release/davell
```

The binary is self-contained (about 1.6 MB). Copy it anywhere, e.g. `~/.local/bin/davell`.

## First start

```
$ davell
Welcome to Davell - private messages over Tor.
What name should your friends see? Alice
Password: ********
Type it again: ********
  Connecting to Tor ████████████████████ 100%  connected
✓ All set, Alice! This is your Davell ID:

    zQ2x...47 characters...

Send it to your friends so they can add you.
```

Davell starts and stops its own Tor. There is nothing to configure.

## Everyday use

```
davell> add <their ID>          send a friend request
davell> requests                see who wants to be your friend
davell> accept 1                accept request number 1
davell> friends                 list your friends
davell> msg bob Hi there!       send a message
davell> chat bob                chat mode: just type, /back to leave
davell> help                    everything else
```

You can name a friend in any of these ways:
- their name or the start of it (`bob`)
- their full name with spaces (`msg Bob Smith hello`)
- their number from `friends`
- the start of their ID

Tab completes commands and names. Mistyped commands get a suggestion.

Incoming messages show up above the prompt as they arrive.

Other commands: `me`, `name`, `rename`, `remove`, `password`, `status`,
`backup`, `clear`, `quit`.

## Where your data is

Davell uses the first of these that applies:
- `--data-dir <folder>` or `DAVELL_HOME`
- `~/.local/share/davell` (`$XDG_DATA_HOME/davell`), if it exists
- `/usr/share/davell`, if the Python version's data is there
- otherwise a new `~/.local/share/davell`

The Python version ran as root. To keep using its identity, either run
`sudo davell` or move the data to your own account:

```sh
sudo cp -a /usr/share/davell ~/.local/share/davell
sudo chown -R $USER: ~/.local/share/davell
```

## Security

All files are encrypted with your password:
- key derivation: scrypt (N=2^17, r=8, p=1)
- per-file keys: HKDF
- encryption: AES-256-GCM

Old Python files are upgraded to this format the first time you log in.

Messages are end-to-end encrypted:
- an ephemeral ECDH P-384 key per connection, signed with your identity key
- AES-256-GCM
- replay protection: nonces and timestamps

On top of the Python version's encryption:
- **Friends are pinned to their key.** A message that claims to be from a
  friend is accepted only if the sender proves it holds that friend's key.
- **Friend requests are verified.** Before accepting, Davell connects to the
  requester's own onion address and checks its key. Nobody can send a
  request in someone else's name.
- **Request answers are verified.** Only the person you sent a request to
  can answer it.
- **Unsafe text is removed.** Terminal escape sequences and invisible
  direction-changing characters in names and messages are stripped.

Some things are never written to disk:
- message history (kept only for the current session)
- command history

## Development

```sh
cargo test
```
