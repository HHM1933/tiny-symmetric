//! Marker traits describing the compile-time properties of a cipher.

use crate::sealed::Sealed;
use core::ffi::c_int;
use hybrid_array::ArraySize;
use openssl_sys::*;

/// Direction of a [`Crypter`](super::crypter::Crypter): encrypt or decrypt.
///
/// This trait is sealed; the only implementors are
/// [`Encrypt`](super::crypter::Encrypt) and
/// [`Decrypt`](super::crypter::Decrypt).
pub trait CipherMode: Sealed {
    /// The `enc` argument passed to `EVP_CipherInit_ex` (`1` = encrypt,
    /// `0` = decrypt).
    const MODE: c_int;
}

/// A cipher backed by an OpenSSL `EVP_CIPHER`.
///
/// This trait is sealed: the set of supported algorithms is closed, which is
/// what makes it sound for [`cipher`](Cipher::cipher) to hand a raw pointer
/// straight to OpenSSL.
pub trait Cipher: Sealed {
    /// Whether the cipher is an AEAD (has an authentication tag). Used to
    /// report tag failures as [`Error::AuthenticationFailed`](crate::error::Error::AuthenticationFailed).
    const IS_AEAD: bool = false;

    /// Returns the `EVP_CIPHER` for this algorithm.
    ///
    /// The returned pointer refers to a static OpenSSL object and must not
    /// be freed. It may be null if the linked OpenSSL build lacks the
    /// algorithm; callers must check.
    fn cipher() -> *const EVP_CIPHER;
}

/// Key length of a cipher, as a type-level integer.
pub trait KeySizeUser {
    /// Key size in bytes.
    type KeySize: ArraySize;
}

/// IV / nonce length of a cipher, as a type-level integer.
pub trait IvSizeUser {
    /// IV size in bytes.
    type IvSize: ArraySize;
}

/// Marks an authenticated cipher (AEAD) and fixes its tag length.
pub trait Aead {
    /// Authentication tag size in bytes.
    type TagSize: ArraySize;
}

/// An unauthenticated stream cipher (AES-CTR, ChaCha20): encryption and
/// decryption are the same keystream XOR.
pub trait StreamCipher: Cipher + KeySizeUser + IvSizeUser {}
