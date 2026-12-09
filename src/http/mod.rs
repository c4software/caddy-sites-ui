//! HTTP pieces shared by the agent and the central: errors, checks of a
//! request, the protocol between them

pub mod error;
pub mod protocol;
pub mod security;
#[cfg(test)]
pub mod testing;
