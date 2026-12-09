//! Signature verification and signing, injected into the node.
//!
//! The default build ships **no** verifier: a relaying node cannot be built
//! until Phase 2 provides a real one (CLAUDE.md rule 8, design decision Q2).
//!
//! - `unauthenticated` feature: [`AcceptAll`] and [`NullSigner`]. The node
//!   emits `AppEvent::InsecureBuild`.
//! - `cfg(any(test, feature = "sim"))`: an insecure test verifier and signer
//!   that use a fixed public secret. They exist so the simulator can tell
//!   "validly signed" from "forged" before real crypto exists. They provide
//!   no security and must never ship in a release build;
//!   `scripts/check-release-artifacts.sh` enforces that in CI by searching
//!   the release rlib for their type names, so do not write those names in
//!   any item or module docs outside the gated module.

use core::fmt;

use crate::ids::PublicKey;
use crate::rng::RandomSource;
use crate::wire::Frame;

/// Result of verifying a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The frame may be cached and relayed.
    Valid,
    /// The frame must be dropped.
    Invalid,
}

/// Decides whether a structurally valid frame may be cached and relayed.
pub trait Verifier {
    /// Verifies `frame`, whose signed region is `signed_region`.
    fn verify(&self, frame: &Frame, signed_region: &[u8]) -> Verdict;

    /// False if this verifier accepts frames without checking signatures.
    /// The node then shows `AppEvent::InsecureBuild` and does not honor
    /// `SOS_CANCEL` (design decision Q8).
    fn authenticates(&self) -> bool {
        true
    }
}

/// Signing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignError;

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("signing failed")
    }
}

impl std::error::Error for SignError {}

/// Produces signatures for frames this node originates, and owns the
/// current key pair. The node decides when to rotate (key policy).
pub trait Signer {
    /// The current public key.
    fn public_key(&self) -> PublicKey;
    /// Signature length: 0 or 64.
    fn signature_len(&self) -> usize;
    /// Writes the signature over `signed_region` into `out`
    /// (`out.len() == signature_len()`).
    fn sign(&self, signed_region: &[u8], out: &mut [u8]) -> Result<(), SignError>;
    /// Replaces the key pair with a fresh one and erases the old private key.
    fn rotate(&mut self, rng: &mut dyn RandomSource) -> Result<(), SignError>;
}

#[cfg(any(test, feature = "sim", feature = "unauthenticated"))]
fn random_key(rng: &mut dyn RandomSource) -> PublicKey {
    let mut k = [0u8; 32];
    rng.fill(&mut k);
    PublicKey(k)
}

/// Accepts every structurally valid frame. **No authentication.**
#[cfg(feature = "unauthenticated")]
#[derive(Debug, Clone, Copy, Default)]
pub struct AcceptAll;

#[cfg(feature = "unauthenticated")]
impl Verifier for AcceptAll {
    fn verify(&self, _frame: &Frame, _signed_region: &[u8]) -> Verdict {
        Verdict::Valid
    }

    fn authenticates(&self) -> bool {
        false
    }
}

/// Produces no signature. The "public key" is 32 random bytes used only for
/// the `sender_key_id`. **No authentication.**
#[cfg(feature = "unauthenticated")]
#[derive(Debug, Clone)]
pub struct NullSigner {
    key: PublicKey,
}

#[cfg(feature = "unauthenticated")]
impl NullSigner {
    /// Creates a signer with a random stand-in key.
    pub fn new(rng: &mut dyn RandomSource) -> Self {
        Self {
            key: random_key(rng),
        }
    }
}

#[cfg(feature = "unauthenticated")]
impl Signer for NullSigner {
    fn public_key(&self) -> PublicKey {
        self.key
    }

    fn signature_len(&self) -> usize {
        0
    }

    fn sign(&self, _signed_region: &[u8], _out: &mut [u8]) -> Result<(), SignError> {
        Ok(())
    }

    fn rotate(&mut self, rng: &mut dyn RandomSource) -> Result<(), SignError> {
        self.key = random_key(rng);
        Ok(())
    }
}

#[cfg(any(test, feature = "sim"))]
mod insecure {
    use sha2::{Digest, Sha256};

    use super::{SignError, Signer, Verdict, Verifier, random_key};
    use crate::error::EncodeError;
    use crate::ids::{KeyId, PublicKey};
    use crate::limits::SIGNATURE_LEN;
    use crate::rng::RandomSource;
    use crate::wire::{Frame, signed_region};

    const SECRET: &[u8] = b"bonghwa insecure test tag, public on purpose";

    /// 64-byte tag over the signed region with a fixed, public secret. Anyone
    /// who reads this source can forge it. Simulator and tests only.
    pub fn insecure_tag(region: &[u8]) -> [u8; SIGNATURE_LEN] {
        let mut out = [0u8; SIGNATURE_LEN];
        for (i, half) in out.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(SECRET);
            h.update([u8::try_from(i).unwrap_or(0)]);
            h.update(region);
            half.copy_from_slice(&h.finalize());
        }
        out
    }

    /// Accepts a frame iff it carries the [`insecure_tag`] of its signed
    /// region. **Insecure; for the simulator and tests only.**
    #[derive(Debug, Clone, Copy, Default)]
    pub struct InsecureTestVerifier;

    impl Verifier for InsecureTestVerifier {
        fn verify(&self, frame: &Frame, signed_region: &[u8]) -> Verdict {
            if frame.signature.as_slice() == insecure_tag(signed_region).as_slice() {
                Verdict::Valid
            } else {
                Verdict::Invalid
            }
        }
    }

    /// Produces [`insecure_tag`] signatures with a random stand-in key.
    /// **Insecure; for the simulator and tests only.**
    #[derive(Debug, Clone)]
    pub struct InsecureTestSigner {
        key: PublicKey,
    }

    impl InsecureTestSigner {
        /// Creates a signer with a random stand-in key.
        pub fn new(rng: &mut dyn RandomSource) -> Self {
            Self {
                key: random_key(rng),
            }
        }

        /// Creates a signer with a given stand-in key.
        pub fn with_key(key: PublicKey) -> Self {
            Self { key }
        }

        /// Fills in `sender_key_id`, `public_key`, and the tag of `frame`
        /// and encodes it. For tests and fuzzing that need valid frames.
        pub fn sign_frame(&self, frame: &Frame) -> Result<Vec<u8>, EncodeError> {
            let mut f = frame.clone();
            f.public_key = Some(self.key);
            f.sender_key_id = KeyId::from_public_key(&self.key);
            f.signature = vec![0; SIGNATURE_LEN];
            let mut bytes = f.encode()?;
            let region = signed_region(&bytes)?;
            let start = bytes.len().saturating_sub(SIGNATURE_LEN);
            if let Some(sig) = bytes.get_mut(start..) {
                sig.copy_from_slice(&insecure_tag(&region));
            }
            Ok(bytes)
        }
    }

    impl Signer for InsecureTestSigner {
        fn public_key(&self) -> PublicKey {
            self.key
        }

        fn signature_len(&self) -> usize {
            SIGNATURE_LEN
        }

        fn sign(&self, signed_region: &[u8], out: &mut [u8]) -> Result<(), SignError> {
            if out.len() != SIGNATURE_LEN {
                return Err(SignError);
            }
            out.copy_from_slice(&insecure_tag(signed_region));
            Ok(())
        }

        fn rotate(&mut self, rng: &mut dyn RandomSource) -> Result<(), SignError> {
            self.key = random_key(rng);
            Ok(())
        }
    }
}

#[cfg(any(test, feature = "sim"))]
pub use insecure::{InsecureTestSigner, InsecureTestVerifier, insecure_tag};
