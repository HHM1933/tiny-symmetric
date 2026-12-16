//! Streaming and one-shot encryption/decryption on top of `EVP_CIPHER_CTX`.
//!
//! # Security notes (read before building on this)
//!
//! This module is a thin primitive and intentionally leaves policy to the
//! caller:
//!
//! * **Unauthenticated output.** When decrypting an AEAD, plaintext is
//!   written to the output buffer as soon as [`Crypter::update`] (or
//!   `decrypt_detached`) runs. It is only authentic once
//!   [`Crypter::finalize`] / `decrypt_detached` returns `Ok`. On failure the
//!   buffer is **not** wiped; the caller must discard it.
//! * **Call order.** For AEADs the order is `update_aad*` → `update*` →
//!   (`set_tag` when decrypting) → `finalize` → (`get_tag` when
//!   encrypting). Violations are reported by OpenSSL at run time, not by the
//!   type system.
//! * **Authentication failures** when decrypting an AEAD are reported as
//!   [`Error::AuthenticationFailed`](crate::error::Error::AuthenticationFailed).
//! * **IV reuse.** Reusing an IV/nonce under the same key breaks the
//!   confidentiality (and for GCM/Poly1305 the authenticity) guarantees.
//!   Nothing here prevents it ([`Crypter::reinit`] only makes it *possible*
//!   to cheaply switch to a new IV; choosing a fresh one is up to you).

use super::traits::*;
use crate::{
    error::{Error, Result},
    sealed::Sealed,
};
use core::{
    ffi::c_int,
    fmt,
    marker::PhantomData,
    ptr::{self, NonNull},
};
use hybrid_array::Array;
use inout::InOutBuf;
use openssl_sys::*;

// Generic AEAD control codes (`EVP_CTRL_AEAD_*` in `<openssl/evp.h>`). They
// share their values with the `EVP_CTRL_GCM_*` codes, and are also what
// ChaCha20-Poly1305 uses.
const EVP_CTRL_AEAD_GET_TAG: c_int = 0x10;
const EVP_CTRL_AEAD_SET_TAG: c_int = 0x11;

/// Scratch size for `EVP_CipherFinal`; larger than `EVP_MAX_BLOCK_LENGTH`.
const FINAL_SCRATCH: usize = 32;

/// Key of cipher `N`, with its length fixed at compile time.
pub type Key<N> = Array<u8, <N as KeySizeUser>::KeySize>;
/// IV / nonce of cipher `N`, with its length fixed at compile time.
pub type Iv<N> = Array<u8, <N as IvSizeUser>::IvSize>;
/// Authentication tag of AEAD `N`, with its length fixed at compile time.
pub type Tag<N> = Array<u8, <N as Aead>::TagSize>;

/// Direction marker: encrypt.
pub struct Encrypt;

/// Direction marker: decrypt.
pub struct Decrypt;

impl Sealed for Encrypt {}
impl Sealed for Decrypt {}

impl CipherMode for Encrypt {
    const MODE: c_int = 1;
}
impl CipherMode for Decrypt {
    const MODE: c_int = 0;
}

/// Owning RAII wrapper around an `EVP_CIPHER_CTX`.
///
/// OpenSSL wipes the context's key schedule in `EVP_CIPHER_CTX_free`.
struct CipherContext {
    ctx: NonNull<EVP_CIPHER_CTX>,
}

// SAFETY: an `EVP_CIPHER_CTX` has no thread affinity; OpenSSL only forbids
// *concurrent* use, which `&mut self` on every operation rules out. It is
// deliberately not `Sync`.
unsafe impl Send for CipherContext {}

impl Drop for CipherContext {
    fn drop(&mut self) {
        // SAFETY: `ctx` was obtained from `EVP_CIPHER_CTX_new` and is freed
        // exactly once, here.
        unsafe {
            EVP_CIPHER_CTX_free(self.ctx.as_ptr());
        }
    }
}

impl CipherContext {
    fn new() -> Option<Self> {
        // SAFETY: no preconditions; returns null on allocation failure.
        let ctx = unsafe { EVP_CIPHER_CTX_new() };
        NonNull::new(ctx).map(|ctx| Self { ctx })
    }

    fn try_clone(&self) -> Result<Self> {
        let new = Self::new().ok_or(Error::NullPointer)?;
        // SAFETY: both pointers refer to valid contexts.
        let result = unsafe { EVP_CIPHER_CTX_copy(new.ctx.as_ptr(), self.ctx.as_ptr()) };
        is_ossl_err!(result);
        Ok(new)
    }

    /// Wraps `EVP_CipherInit_ex`. Passing a null `cipher` and/or `key`
    /// keeps the value already set on the context (used to change only the
    /// IV).
    ///
    /// # Safety
    ///
    /// `cipher`, if non-null, must be a valid `EVP_CIPHER`. `key` and `iv`,
    /// if non-null, must point to at least the key / IV length of the
    /// context's cipher.
    unsafe fn cipher_init(
        &mut self,
        cipher: *const EVP_CIPHER,
        key: *const u8,
        iv: *const u8,
        enc: c_int,
    ) -> Result<()> {
        let result =
            unsafe { EVP_CipherInit_ex(self.ctx.as_ptr(), cipher, ptr::null_mut(), key, iv, enc) };
        is_ossl_err!(result);
        Ok(())
    }

    /// Feeds `input` to `EVP_CipherUpdate`, splitting it into `c_int`-sized
    /// pieces. Returns the total number of bytes written to `output`.
    ///
    /// With a null `output` the input is treated as AAD.
    ///
    /// # Safety
    ///
    /// If `output` is non-null it must be valid for writes of `input.len()`
    /// bytes (stream ciphers and AEADs never write more than they read). It
    /// may alias `input` exactly (in-place) but must not partially overlap.
    unsafe fn update_auto(&mut self, input: &[u8], mut output: *mut u8) -> Result<usize> {
        let mut update_len = 0;
        for chunk in input.chunks(c_int::MAX as usize) {
            let len = chunk.len() as c_int;
            let mut outl = 0;
            // SAFETY: forwarded from this function's contract; `chunk` is a
            // valid slice of `len` bytes.
            let result = unsafe {
                EVP_CipherUpdate(self.ctx.as_ptr(), output, &mut outl, chunk.as_ptr(), len)
            };
            is_ossl_err!(result);

            let written = outl as usize;
            update_len += written;
            if !output.is_null() {
                // SAFETY: `written <= chunk.len()`, so this stays inside the
                // caller-provided output buffer.
                output = unsafe { output.add(written) };
            }
        }
        Ok(update_len)
    }

    /// # Safety
    ///
    /// `tag` must be valid for `len` bytes of writes.
    unsafe fn get_tag(&mut self, tag: *mut u8, len: c_int) -> Result<()> {
        let result = unsafe {
            EVP_CIPHER_CTX_ctrl(self.ctx.as_ptr(), EVP_CTRL_AEAD_GET_TAG, len, tag as *mut _)
        };
        is_ossl_err!(result);
        Ok(())
    }

    /// # Safety
    ///
    /// `tag` must be valid for `len` bytes of reads.
    unsafe fn set_tag(&mut self, tag: *const u8, len: c_int) -> Result<()> {
        let result = unsafe {
            EVP_CIPHER_CTX_ctrl(self.ctx.as_ptr(), EVP_CTRL_AEAD_SET_TAG, len, tag as *mut _)
        };
        is_ossl_err!(result);
        Ok(())
    }

    /// Runs `EVP_CipherFinal`. For stream ciphers and AEADs this produces no
    /// output bytes; when decrypting an AEAD it verifies the tag.
    fn finalize(&mut self) -> Result<()> {
        let mut outl = 0;
        let mut scratch = [0u8; FINAL_SCRATCH];
        // SAFETY: `scratch` is larger than any final block OpenSSL can emit.
        let result =
            unsafe { EVP_CipherFinal(self.ctx.as_ptr(), scratch.as_mut_ptr(), &mut outl) };
        is_ossl_err!(result);
        Ok(())
    }
}

/// Finalizes `ctx`, mapping a failed AEAD decryption to
/// [`Error::AuthenticationFailed`].
fn finalize_ctx<C: Cipher, M: CipherMode>(ctx: &mut CipherContext) -> Result<()> {
    match ctx.finalize() {
        Err(Error::OpenSsl(_)) if C::IS_AEAD && M::MODE == <Decrypt as CipherMode>::MODE => {
            Err(Error::AuthenticationFailed)
        }
        other => other,
    }
}

/// A cipher context for algorithm `C` in direction `M`
/// ([`Encrypt`] or [`Decrypt`]).
///
/// Use the aliases in [`symm`](super) (e.g.
/// [`Aes256GcmEnc`](super::Aes256GcmEnc)) rather than naming this type
/// directly.
///
/// `Crypter` is `Send` (it may be moved between threads) but not `Sync`.
/// See the [module docs](self) for the security caveats.
pub struct Crypter<C, M> {
    ctx: CipherContext,
    _cipher: PhantomData<C>,
    _mode: PhantomData<M>,
}

impl<C, M> fmt::Debug for Crypter<C, M> {
    /// Deliberately prints no key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crypter").finish_non_exhaustive()
    }
}

impl<C: Cipher + KeySizeUser + IvSizeUser, M: CipherMode> Crypter<C, M> {
    /// Creates a context initialised with `key` and `iv`.
    ///
    /// Key and IV lengths are enforced by the types.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL cannot allocate a context, does not
    /// provide the algorithm, or fails to initialise it.
    pub fn new(key: &Key<C>, iv: &Iv<C>) -> Result<Self> {
        let mut ctx = CipherContext::new().ok_or(Error::NullPointer)?;
        let cipher = C::cipher();
        is_null_err!(cipher);
        // SAFETY: `cipher` is non-null and valid; `key`/`iv` are arrays whose
        // lengths are exactly the cipher's key/IV sizes by construction.
        unsafe { ctx.cipher_init(cipher, key.as_ptr(), iv.as_ptr(), M::MODE)? };
        Ok(Self {
            ctx,
            _cipher: PhantomData,
            _mode: PhantomData,
        })
    }

    /// Resets the context to start a new message under the **same key**
    /// with a new `iv`, avoiding the cost of allocating a context and
    /// re-deriving the key schedule.
    ///
    /// Any in-progress message is discarded. The new `iv` must not have been
    /// used before with this key.
    ///
    /// This follows OpenSSL's documented `EVP_CipherInit_ex(ctx, NULL, NULL,
    /// NULL, iv, enc)` re-initialisation. It is tested here with AES-GCM and
    /// AES-CTR.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL rejects the re-initialisation.
    pub fn reinit(&mut self, iv: &Iv<C>) -> Result<()> {
        // SAFETY: null cipher/key keep the existing ones; `iv` is an array of
        // exactly the cipher's IV length.
        unsafe { self.ctx.cipher_init(ptr::null(), ptr::null(), iv.as_ptr(), M::MODE) }
    }
}

impl<C: Cipher, M: CipherMode> Crypter<C, M> {
    /// Finishes the operation.
    ///
    /// * Encrypting: call [`get_tag`](Crypter::get_tag) afterwards (AEAD).
    /// * Decrypting an AEAD: call [`set_tag`](Crypter::set_tag) **before**
    ///   this; it fails if the tag does not match.
    ///
    /// # Errors
    ///
    /// [`Error::AuthenticationFailed`] when decrypting an AEAD whose tag,
    /// key, IV, AAD or ciphertext do not match; another error if OpenSSL
    /// fails for a different reason.
    pub fn finalize(&mut self) -> Result<()> {
        finalize_ctx::<C, M>(&mut self.ctx)
    }
}

impl<C, M> Crypter<C, M> {
    /// Processes one chunk of data, writing the result into the output side
    /// of `in_out`. Can be called any number of times.
    ///
    /// Returns the number of bytes written (equal to the input length for
    /// all supported ciphers).
    ///
    /// # Security
    ///
    /// When decrypting an AEAD the output is **unauthenticated** until
    /// [`finalize`](Crypter::finalize) succeeds.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL rejects the operation, e.g. calling
    /// this after `finalize`, or (for AEADs) feeding AAD after data.
    #[inline]
    pub fn update(&mut self, mut in_out: InOutBuf<u8>) -> Result<usize> {
        let output = in_out.get_out().as_mut_ptr();
        let input = in_out.get_in();

        // SAFETY: `InOutBuf` guarantees input and output have equal length
        // and are either identical (in-place) or disjoint.
        unsafe { self.ctx.update_auto(input, output) }
    }

    /// Duplicates the context, including its current mid-message state, so
    /// that the two copies can continue independently.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL cannot allocate or copy the context.
    pub fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            ctx: self.ctx.try_clone()?,
            _cipher: PhantomData,
            _mode: PhantomData,
        })
    }
}

impl<C: Aead, M> Crypter<C, M> {
    /// Feeds additional authenticated data (AAD). Can be called repeatedly,
    /// but must happen before the first [`update`](Crypter::update).
    ///
    /// Returns the number of AAD bytes processed.
    ///
    /// # Errors
    ///
    /// Returns an error if called after data has been processed.
    #[inline(always)]
    pub fn update_aad(&mut self, input: &[u8]) -> Result<usize> {
        // SAFETY: a null output pointer selects AAD mode and is never written.
        unsafe { self.ctx.update_auto(input, ptr::null_mut()) }
    }
}

impl<C: Aead> Crypter<C, Encrypt> {
    /// Writes the authentication tag into `tag`. Call after
    /// [`finalize`](Crypter::finalize).
    ///
    /// # Errors
    ///
    /// Returns an error if called before `finalize`.
    #[inline(always)]
    pub fn get_tag(&mut self, tag: &mut Tag<C>) -> Result<()> {
        // SAFETY: `tag` is an array of exactly `tag.len()` bytes.
        unsafe { self.ctx.get_tag(tag.as_mut_ptr(), tag.len() as c_int) }
    }
}

impl<C: Aead> Crypter<C, Decrypt> {
    /// Sets the expected authentication tag. Call before
    /// [`finalize`](Crypter::finalize).
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL rejects the tag (e.g. wrong state).
    #[inline(always)]
    pub fn set_tag(&mut self, tag: &Tag<C>) -> Result<()> {
        // SAFETY: `tag` is an array of exactly `tag.len()` bytes.
        unsafe { self.ctx.set_tag(tag.as_ptr(), tag.len() as c_int) }
    }
}

impl<C: Aead + Cipher + KeySizeUser + IvSizeUser> Crypter<C, Encrypt> {
    /// One-shot AEAD encryption. Writes the ciphertext to the output side
    /// of `in_out` and the authentication tag to `tag`.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL fails.
    pub fn encrypt_detached(
        key: &Key<C>,
        iv: &Iv<C>,
        aad: Option<&[u8]>,
        in_out: InOutBuf<u8>,
        tag: &mut Tag<C>,
    ) -> Result<()> {
        let mut crypter = Self::new(key, iv)?;
        if let Some(aad) = aad {
            crypter.update_aad(aad)?;
        }
        crypter.update(in_out)?;
        crypter.finalize()?;
        crypter.get_tag(tag)
    }
}

impl<C: Aead + Cipher + KeySizeUser + IvSizeUser> Crypter<C, Decrypt> {
    /// One-shot AEAD decryption and verification.
    ///
    /// # Security
    ///
    /// On `Err` the output buffer may already contain unauthenticated
    /// plaintext. It is **not** wiped; the caller must discard it.
    ///
    /// # Errors
    ///
    /// [`Error::AuthenticationFailed`] if the tag, key, IV, AAD or
    /// ciphertext do not match; another error if OpenSSL fails otherwise.
    pub fn decrypt_detached(
        key: &Key<C>,
        iv: &Iv<C>,
        aad: Option<&[u8]>,
        in_out: InOutBuf<u8>,
        tag: &Tag<C>,
    ) -> Result<()> {
        let mut crypter = Self::new(key, iv)?;
        if let Some(aad) = aad {
            crypter.update_aad(aad)?;
        }
        crypter.update(in_out)?;
        crypter.set_tag(tag)?;
        crypter.finalize()
    }
}

impl<C: StreamCipher, M: CipherMode> Crypter<C, M> {
    /// One-shot keystream XOR for an unauthenticated stream cipher.
    ///
    /// Encryption and decryption are the same operation, so this is
    /// available on both the `*Enc` and `*Dec` aliases. There is no
    /// authentication: tampered data decrypts to garbage without any error.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL fails.
    pub fn apply_keystream(key: &Key<C>, iv: &Iv<C>, in_out: InOutBuf<u8>) -> Result<()> {
        let mut crypter = Self::new(key, iv)?;
        crypter.update(in_out)?;
        crypter.finalize()
    }
}
