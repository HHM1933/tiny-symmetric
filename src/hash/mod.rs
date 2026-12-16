//! SHA-2, SHA-3 and SHAKE digests. Requires the `hash` cargo feature.

pub mod hasher;
pub mod algorithm;
use hasher::Hasher;

/// SHA2-224.
pub type Sha2_224 = Hasher<algorithm::Sha2_224>;
/// SHA2-256.
pub type Sha2_256 = Hasher<algorithm::Sha2_256>;
/// SHA2-384.
pub type Sha2_384 = Hasher<algorithm::Sha2_384>;
/// SHA2-512.
pub type Sha2_512 = Hasher<algorithm::Sha2_512>;

/// SHA3-224.
pub type Sha3_224 = Hasher<algorithm::Sha3_224>;
/// SHA3-256.
pub type Sha3_256 = Hasher<algorithm::Sha3_256>;
/// SHA3-384.
pub type Sha3_384 = Hasher<algorithm::Sha3_384>;
/// SHA3-512.
pub type Sha3_512 = Hasher<algorithm::Sha3_512>;

/// SHAKE128.
pub type Shake128 = Hasher<algorithm::Shake128>;
/// SHAKE256.
pub type Shake256 = Hasher<algorithm::Shake256>;
