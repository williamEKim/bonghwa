//! Identifier types carried on the wire.

use core::fmt;

use sha2::{Digest, Sha256};

use crate::limits::{ID_LEN, PUBLIC_KEY_LEN};

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// Random 8-byte identifier of one originated frame.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub [u8; ID_LEN]);

/// Identifier of an SOS incident: the `message_id` of its first beacon.
pub type IncidentId = MessageId;

/// First 8 bytes of SHA-256 of the sender's public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(pub [u8; ID_LEN]);

/// A sender's 32-byte public key. Phase 1 does not interpret it; only the
/// [`KeyId`] derivation is checked.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(pub [u8; PUBLIC_KEY_LEN]);

impl MessageId {
    /// True if all bytes are zero. Zero ids are invalid on the wire.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; ID_LEN]
    }
}

impl KeyId {
    /// True if all bytes are zero. Zero ids are invalid on the wire.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; ID_LEN]
    }

    /// Derives the key id of a public key: `SHA-256(public_key)[0..8]`.
    pub fn from_public_key(key: &PublicKey) -> Self {
        let digest = Sha256::digest(key.0);
        let mut id = [0u8; ID_LEN];
        for (dst, src) in id.iter_mut().zip(digest.iter()) {
            *dst = *src;
        }
        Self(id)
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageId(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyId(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}
