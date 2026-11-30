//! The PASS vault: header with key slots (`header`) and the unlocked session (`session`).

pub mod header;
pub mod session;

pub use header::{HeaderInfo, VaultHeader};
pub use session::{
    MediaRecord, SecretInput, SecretRecord, SecretSummary, Session, VaultIndex, VaultSettings,
};
