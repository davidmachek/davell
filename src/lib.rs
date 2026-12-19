//! Davell Message System: private, end-to-end encrypted messaging over Tor.
//!
//! The wire protocol and the storage format are compatible with the Python
//! version of Davell, so both can talk to each other and share data files.

pub mod app;
pub mod crypto;
pub mod ids;
pub mod peer;
pub mod protocol;
pub mod server;
pub mod storage;
pub mod text;
pub mod tor;
