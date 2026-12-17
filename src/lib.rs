//! Woodpecker – lesender Active-Directory-Security-Quickcheck.
//!
//! Schichten:
//! - [`ldap`]: Verbindung, Bind, paged Search, Rohdaten (`RawEntry`)
//! - [`collector`]: LDAP-Abfragen → interne Modelle ([`model::Snapshot`])
//! - [`checks`]: reine Funktionen auf dem Snapshot, ohne Netzwerk
//! - [`report`]: JSON, Konsole (HTML ab M3)
//!
//! Das Tool schreibt nie ins AD. Es gibt im gesamten Code keinen Aufruf von
//! add/modify/delete/modifydn.

pub mod app;
pub mod checks;
pub mod cli;
pub mod collector;
pub mod config;
pub mod error;
pub mod ldap;
pub mod model;
pub mod report;

pub use error::{AdqError, Result};
