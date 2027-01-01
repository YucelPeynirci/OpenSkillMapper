//! OpenSkillMapper: local-first, verified Agent Skills search, auditing, and on-demand loading.

pub mod catalog;
pub mod cli;
pub mod discovery;
mod error;
pub mod installer;
pub mod license;
pub mod mcp;
mod models;
pub mod net;
pub mod parser;
pub mod provenance;
pub mod security;
pub mod sources;
mod store;
mod util;

pub use catalog::SkillCatalog;
pub use discovery::{IndexedSkills, RemoteGuard};
pub use error::{Error, Result};
pub use models::*;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
