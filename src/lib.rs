//! Thin, allocation-free bindings to OpenSSL's `EVP` symmetric ciphers and
//! digests, meant as a low-level building block.
//!
//! # Design goals
//!
//! * **Speed:** every operation maps directly onto one `EVP_*` call.
//! * **Streaming:** ciphers expose `update_aad` / `update` / `finalize`.
//! * **Compile-time sizes:** key, IV and tag lengths are part of the type, so
//!   a wrong-length key cannot be constructed.
//! * **Reusable and `Send`:** contexts can be re-initialised
//!   ([`reinit`](symm::crypter::Crypter::reinit)) and moved across threads.
//! * **Closed set of algorithms:** [`Cipher`](symm::traits::Cipher),
//!   [`CipherMode`](symm::traits::CipherMode) and
//!   [`DigestAlgo`](hash::hasher::DigestAlgo) are sealed.
//!
//! # What this crate deliberately does *not* do
//!
//! This is a primitive, not a misuse-resistant high-level API. The caller
//! (or the abstraction layer built on top) is responsible for:
//!
//! * never reusing an IV/nonce with the same key,
//! * calling `update_aad` before any `update`,
//! * not using decrypted output before the tag has been verified by
//!   `finalize` (output is written eagerly and is **not** wiped on failure).
//!
//! # Example
//!
//! ```no_run
//! use tiny_symmetric::symm::{
//!     inout::InOutBuf, Aes256GcmDec, Aes256GcmEnc,
//!     cipher::Aes256Gcm,
//!     crypter::{Iv, Key, Tag},
//! };
//!
//! let key = Key::<Aes256Gcm>::default();
//! let iv = Iv::<Aes256Gcm>::default(); // never reuse an IV in real code!
//! let mut data = *b"hello world";
//! let mut tag = Tag::<Aes256Gcm>::default();
//!
//! Aes256GcmEnc::encrypt_detached(&key, &iv, Some(&b"aad"[..]), InOutBuf::from(&mut data[..]), &mut tag).unwrap();
//! Aes256GcmDec::decrypt_detached(&key, &iv, Some(&b"aad"[..]), InOutBuf::from(&mut data[..]), &tag).unwrap();
//! assert_eq!(&data, b"hello world");
//! ```
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

const _: () = {
    assert!(size_of::<core::ffi::c_uchar>() == size_of::<u8>());
    assert!(size_of::<core::ffi::c_int>() == size_of::<i32>());
};

/// Sealing helper: types outside this crate cannot implement traits that
/// require [`Sealed`](sealed::Sealed).
mod sealed {
    pub trait Sealed {}
}

#[macro_use]
pub mod error;
pub mod symm;

#[cfg(feature = "hash")]
pub mod hash;
