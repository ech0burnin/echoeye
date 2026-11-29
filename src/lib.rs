//! Echoeye library root. The daemon modules live here so the binary
//! (`src/main.rs`) and integration tests (`tests/`) share one code path —
//! M2.7's failover test drives the same gossip/election loop as `run`.

pub mod checks;
pub mod channels;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod docker;
pub mod elector;
pub mod events;
pub mod logging;
pub mod ntfy;
pub mod release;
pub mod routing;
pub mod selfstats;
pub mod sitereport;
pub mod sshmatrix;
pub mod testfail;
pub mod transport;
pub mod tunnel;
pub mod webui;
