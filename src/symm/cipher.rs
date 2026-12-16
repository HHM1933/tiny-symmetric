//! The supported cipher algorithms.
//!
//! Each type is a zero-sized marker that selects an `EVP_CIPHER` and fixes
//! the key, IV and (for AEADs) tag sizes at compile time.

use crate::{sealed::Sealed, symm::traits::*};
use hybrid_array::sizes::{U12, U16, U24, U32};
use openssl_sys::*;

macro_rules! define_cipher {
    ($(#[$meta:meta])* $name:ident, $evp:ident, key: $key:ty, iv: $iv:ty, aead: $aead:literal) => {
        $(#[$meta])*
        pub struct $name;

        impl Sealed for $name {}

        impl Cipher for $name {
            const IS_AEAD: bool = $aead;

            #[inline]
            fn cipher() -> *const EVP_CIPHER {
                // SAFETY: the `EVP_*` getters take no arguments and return a
                // pointer to a static object (or null if unsupported).
                unsafe { $evp() }
            }
        }

        impl KeySizeUser for $name {
            type KeySize = $key;
        }

        impl IvSizeUser for $name {
            type IvSize = $iv;
        }
    };
}

macro_rules! impl_aead_tag16 {
    ($($name:ty),+ $(,)?) => {
        $(
            impl Aead for $name {
                type TagSize = U16;
            }
        )+
    };
}

define_cipher!(
    /// AES-128 in GCM mode: 16-byte key, 12-byte IV, 16-byte tag.
    Aes128Gcm, EVP_aes_128_gcm, key: U16, iv: U12, aead: true
);
define_cipher!(
    /// AES-192 in GCM mode: 24-byte key, 12-byte IV, 16-byte tag.
    Aes192Gcm, EVP_aes_192_gcm, key: U24, iv: U12, aead: true
);
define_cipher!(
    /// AES-256 in GCM mode: 32-byte key, 12-byte IV, 16-byte tag.
    Aes256Gcm, EVP_aes_256_gcm, key: U32, iv: U12, aead: true
);
define_cipher!(
    /// ChaCha20-Poly1305 (RFC 8439): 32-byte key, 12-byte nonce, 16-byte tag.
    Chacha20Poly1305, EVP_chacha20_poly1305, key: U32, iv: U12, aead: true
);

impl_aead_tag16!(Aes128Gcm, Aes192Gcm, Aes256Gcm, Chacha20Poly1305);

define_cipher!(
    /// AES-128 in CTR mode (unauthenticated): 16-byte key, 16-byte initial
    /// counter block.
    Aes128Ctr, EVP_aes_128_ctr, key: U16, iv: U16, aead: false
);
define_cipher!(
    /// AES-192 in CTR mode (unauthenticated): 24-byte key, 16-byte initial
    /// counter block.
    Aes192Ctr, EVP_aes_192_ctr, key: U24, iv: U16, aead: false
);
define_cipher!(
    /// AES-256 in CTR mode (unauthenticated): 32-byte key, 16-byte initial
    /// counter block.
    Aes256Ctr, EVP_aes_256_ctr, key: U32, iv: U16, aead: false
);
define_cipher!(
    /// Raw ChaCha20 stream cipher (unauthenticated), OpenSSL flavour.
    ///
    /// The 16-byte IV is a **4-byte little-endian block counter followed by
    /// the 12-byte nonce** (RFC 8439 layout), not just a nonce.
    Chacha20, EVP_chacha20, key: U32, iv: U16, aead: false
);

macro_rules! impl_stream_cipher {
    ($($name:ty),+ $(,)?) => {
        $( impl StreamCipher for $name {} )+
    };
}

impl_stream_cipher!(Aes128Ctr, Aes192Ctr, Aes256Ctr, Chacha20);
