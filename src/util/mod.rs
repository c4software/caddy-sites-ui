//! Helpers shared by every part: no state of the application, no HTTP

pub mod crypto;
pub mod fs;
pub mod net;
pub mod sync;
pub mod text;
pub mod time;

/// Whether this process runs as root (effective user)
pub fn is_root() -> bool {
    // SAFETY: a plain system call, without arguments
    unsafe { libc::geteuid() == 0 }
}
