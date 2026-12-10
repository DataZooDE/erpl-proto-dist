//! Logon password scrambling.
//!
//! See `docs/spec/04-password.md`.
//!
//! This is obfuscation, not encryption: the transform is symmetric and the key
//! material travels in the same field. It defends against a casual reader of a
//! trace, nothing more. **Confidentiality on the wire requires SNC.** Callers
//! must not treat a scrambled password as protected.

/// The 64-byte substitution table.
const SCRAMBLE_TABLE: [u8; 64] = [
    0xf0, 0xed, 0x53, 0xb8, 0x32, 0x44, 0xf1, 0xf8, 0x76, 0xc6, 0x79, 0x59, 0xfd, 0x4f, 0x13, 0xa2,
    0xc1, 0x51, 0x95, 0xec, 0x54, 0x83, 0xc2, 0x34, 0x77, 0x49, 0x43, 0xa2, 0x7d, 0xe2, 0x65, 0x96,
    0x5e, 0x53, 0x98, 0x78, 0x9a, 0x17, 0xa3, 0x3c, 0xd3, 0x83, 0xa8, 0xb8, 0x29, 0xfb, 0xdc, 0xa5,
    0x55, 0xd7, 0x02, 0x77, 0x84, 0x13, 0xac, 0xdd, 0xf9, 0xb8, 0x31, 0x16, 0x61, 0x0e, 0x6d, 0xfa,
];

/// Longest password the field accommodates.
pub const MAX_PASSWORD_LEN: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordError {
    TooLong { len: usize, max: usize },
    /// The transform is byte-wise over ASCII; non-ASCII would not survive it.
    NotAscii,
}

impl core::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PasswordError::TooLong { len, max } => {
                write!(f, "password of {len} bytes exceeds the maximum of {max}")
            }
            PasswordError::NotAscii => {
                write!(f, "password contains characters outside printable ASCII")
            }
        }
    }
}

impl core::error::Error for PasswordError {}

/// Derives the two mixing constants from the seed.
fn mixers(seed: u32) -> u32 {
    let mixed = seed ^ (seed >> 5);
    mixed ^ (seed << 1)
}

/// Applies the symmetric transform. Scrambling and unscrambling are the same
/// operation, which is why one function serves both directions.
fn transform(seed: u32, bytes: &mut [u8]) {
    let start = mixers(seed);
    for (index, byte) in bytes.iter_mut().enumerate() {
        let table = SCRAMBLE_TABLE[(start.wrapping_add(index as u32) & 0x3f) as usize];
        // Computed in u64 so the multiply cannot overflow before truncation;
        // the low byte is all that is used.
        let i = index as u64;
        let seed_term = ((seed as u64).wrapping_mul(i).wrapping_mul(i).wrapping_sub(i) & 0xff) as u8;
        *byte ^= table ^ seed_term;
    }
}

/// Builds the `0x0117` password field: a 4-byte little-endian seed followed by
/// the scrambled password.
pub fn scramble(password: &str, seed: u32) -> Result<Vec<u8>, PasswordError> {
    if password.len() > MAX_PASSWORD_LEN {
        return Err(PasswordError::TooLong {
            len: password.len(),
            max: MAX_PASSWORD_LEN,
        });
    }
    if !password.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(PasswordError::NotAscii);
    }

    let mut out = Vec::with_capacity(4 + password.len());
    out.extend_from_slice(&seed.to_le_bytes());
    out.extend_from_slice(password.as_bytes());
    transform(seed, &mut out[4..]);
    Ok(out)
}

/// Recovers the cleartext from a `0x0117` field.
///
/// Present because the tracing proxy must be able to show what a captured
/// logon actually sent when explicitly asked to reveal secrets, and because it
/// lets the scrambler be tested against real captured bytes.
pub fn unscramble(field: &[u8]) -> Option<String> {
    if field.len() < 4 {
        return None;
    }
    let seed = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
    let mut body = field[4..].to_vec();
    transform(seed, &mut body);
    String::from_utf8(body).ok()
}
