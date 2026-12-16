//! Marker types selecting a digest algorithm.

use super::hasher::DigestAlgo;
use crate::sealed::Sealed;
use openssl_sys::*;

/// SHA-224.
pub struct Sha2_224;
/// SHA-256.
pub struct Sha2_256;
/// SHA-384.
pub struct Sha2_384;
/// SHA-512.
pub struct Sha2_512;

/// SHA3-224.
pub struct Sha3_224;
/// SHA3-256.
pub struct Sha3_256;
/// SHA3-384.
pub struct Sha3_384;
/// SHA3-512.
pub struct Sha3_512;

/// SHAKE128 extendable-output function.
pub struct Shake128;
/// SHAKE256 extendable-output function.
pub struct Shake256;

macro_rules! impl_digest_algo {
    ($(($name: ident, $algo: ident)),+ $(,)?) => {
        $(
        impl Sealed for $name {}

        impl DigestAlgo for $name {
            fn algorithm() -> *const EVP_MD {
                // SAFETY: the `EVP_*` getters take no arguments and return a
                // pointer to a static object (or null if unsupported).
                unsafe { $algo() }
            }
        }
        )+
    };
}

impl_digest_algo!(
    (Sha2_224, EVP_sha224),
    (Sha2_256, EVP_sha256),
    (Sha2_384, EVP_sha384),
    (Sha2_512, EVP_sha512),
    (Sha3_224, EVP_sha3_224),
    (Sha3_256, EVP_sha3_256),
    (Sha3_384, EVP_sha3_384),
    (Sha3_512, EVP_sha3_512),
    (Shake128, EVP_shake128),
    (Shake256, EVP_shake256),
);
