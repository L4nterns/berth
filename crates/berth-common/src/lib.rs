pub mod protocol;
pub mod tunnel;
pub mod uninstall;
pub mod validation;

pub use protocol::*;
pub use tunnel::*;
pub use validation::*;

/// Compares two byte slices in constant time with respect to their contents.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
