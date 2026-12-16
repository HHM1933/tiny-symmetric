//! Streaming and one-shot hashing on top of `EVP_MD_CTX`.

use super::algorithm::*;
use crate::{
    error::{Error, Result},
    sealed::Sealed,
};
use core::{
    fmt,
    marker::PhantomData,
    ptr::{self, NonNull},
};
use openssl_sys::*;

/// A digest backed by an OpenSSL `EVP_MD`.
///
/// This trait is sealed; the set of supported algorithms is closed.
pub trait DigestAlgo: Sealed {
    /// Returns the `EVP_MD` for this algorithm (a static object, never
    /// freed by the caller; null if the linked OpenSSL lacks it).
    fn algorithm() -> *const EVP_MD;
}

/// Owning RAII wrapper around an `EVP_MD_CTX`.
struct MdContext {
    ctx: NonNull<EVP_MD_CTX>,
}

// SAFETY: an `EVP_MD_CTX` has no thread affinity; OpenSSL only forbids
// *concurrent* use, which `&mut self` on every operation rules out. It is
// deliberately not `Sync`.
unsafe impl Send for MdContext {}

impl Drop for MdContext {
    fn drop(&mut self) {
        // SAFETY: `ctx` came from `EVP_MD_CTX_new` and is freed once.
        unsafe {
            EVP_MD_CTX_free(self.ctx.as_ptr());
        }
    }
}

impl MdContext {
    fn new() -> Option<Self> {
        // SAFETY: no preconditions; returns null on allocation failure.
        let ctx = unsafe { EVP_MD_CTX_new() };
        NonNull::new(ctx).map(|ctx| Self { ctx })
    }

    fn as_ptr(&self) -> *mut EVP_MD_CTX {
        self.ctx.as_ptr()
    }

    fn try_clone(&self) -> Result<Self> {
        let new = Self::new().ok_or(Error::NullPointer)?;
        // SAFETY: both pointers refer to valid contexts.
        let result = unsafe { EVP_MD_CTX_copy_ex(new.as_ptr(), self.as_ptr()) };
        is_ossl_err!(result);
        Ok(new)
    }
}

/// An incremental hasher for algorithm `A`.
///
/// Use the aliases in [`hash`](super) (e.g. [`Sha2_256`](super::Sha2_256)).
/// Fixed-output algorithms take a `&mut [u8; N]` in `finalize`/`hash`;
/// SHAKE takes any `&mut [u8]` and fills it entirely.
///
/// `Hasher` is `Send` but not `Sync`.
pub struct Hasher<A> {
    ctx: MdContext,
    _algorithm: PhantomData<A>,
}

impl<A> fmt::Debug for Hasher<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher").finish_non_exhaustive()
    }
}

impl<A> Hasher<A> {
    /// Duplicates the hasher, including everything absorbed so far.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL cannot allocate or copy the context.
    pub fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            ctx: self.ctx.try_clone()?,
            _algorithm: PhantomData,
        })
    }
}

impl<A: DigestAlgo> Hasher<A> {
    /// Creates a new hasher.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL cannot allocate a context, does not
    /// provide the algorithm, or fails to initialise it.
    pub fn new() -> Result<Self> {
        let ctx = MdContext::new().ok_or(Error::NullPointer)?;
        let mut hasher = Self {
            ctx,
            _algorithm: PhantomData,
        };
        hasher.reset()?;
        Ok(hasher)
    }

    /// Discards everything absorbed so far and starts a new hash, reusing
    /// the context.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL fails.
    pub fn reset(&mut self) -> Result<()> {
        let algo = A::algorithm();
        is_null_err!(algo);
        // SAFETY: `ctx` is a valid context and `algo` is non-null.
        let result = unsafe { EVP_DigestInit_ex(self.ctx.as_ptr(), algo, ptr::null_mut()) };
        is_ossl_err!(result);
        Ok(())
    }

    /// Absorbs `input`. Can be called any number of times.
    ///
    /// # Errors
    ///
    /// Returns an error if OpenSSL fails.
    pub fn update(&mut self, input: &[u8]) -> Result<()> {
        // SAFETY: the pointer/length pair comes from a valid slice.
        let result = unsafe {
            EVP_DigestUpdate(self.ctx.as_ptr(), input.as_ptr() as *const _, input.len())
        };
        is_ossl_err!(result);
        Ok(())
    }
}

macro_rules! impl_final_fixed {
    ($(($name: ident, $len: literal)),+ $(,)?) => {
        $(
        impl Hasher<$name> {
            /// Finishes hashing and writes the digest into `out`.
            ///
            /// # Errors
            ///
            /// Returns an error if OpenSSL fails.
            pub fn finalize(mut self, out: &mut [u8; $len]) -> Result<()> {
                self.squeeze(out)
            }

            /// Like [`finalize`](Self::finalize), but keeps the hasher and
            /// resets it so it can hash another message.
            ///
            /// # Errors
            ///
            /// Returns an error if OpenSSL fails.
            pub fn finalize_reset(&mut self, out: &mut [u8; $len]) -> Result<()> {
                self.squeeze(out)?;
                self.reset()
            }

            fn squeeze(&mut self, out: &mut [u8; $len]) -> Result<()> {
                let mut out_len = 0;
                // SAFETY: `out` has exactly this digest's length.
                let result = unsafe {
                    EVP_DigestFinal_ex(self.ctx.as_ptr(), out.as_mut_ptr(), &mut out_len)
                };
                is_ossl_err!(result);
                Ok(())
            }

            /// One-shot hash of `input` into `out`.
            ///
            /// # Errors
            ///
            /// Returns an error if OpenSSL fails.
            pub fn hash(input: &[u8], out: &mut [u8; $len]) -> Result<()> {
                let mut hasher = Self::new()?;
                hasher.update(input)?;
                hasher.finalize(out)
            }
        }
        )+
    };
}

macro_rules! impl_final_xof {
    ($($name: ident),+ $(,)?) => {
        $(
        impl Hasher<$name> {
            /// Finishes hashing and fills `out` with output of exactly
            /// `out.len()` bytes (an empty `out` is a no-op).
            ///
            /// # Errors
            ///
            /// Returns an error if OpenSSL fails.
            pub fn finalize(mut self, out: &mut [u8]) -> Result<()> {
                self.squeeze(out)
            }

            /// Like [`finalize`](Self::finalize), but keeps the hasher and
            /// resets it so it can hash another message.
            ///
            /// # Errors
            ///
            /// Returns an error if OpenSSL fails.
            pub fn finalize_reset(&mut self, out: &mut [u8]) -> Result<()> {
                self.squeeze(out)?;
                self.reset()
            }

            fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
                if out.is_empty() {
                    return Ok(());
                }
                // SAFETY: the pointer/length pair comes from a valid slice.
                let result = unsafe {
                    EVP_DigestFinalXOF(self.ctx.as_ptr(), out.as_mut_ptr(), out.len())
                };
                is_ossl_err!(result);
                Ok(())
            }

            /// One-shot XOF of `input`, filling `out` entirely.
            ///
            /// # Errors
            ///
            /// Returns an error if OpenSSL fails.
            pub fn hash(input: &[u8], out: &mut [u8]) -> Result<()> {
                let mut hasher = Self::new()?;
                hasher.update(input)?;
                hasher.finalize(out)
            }
        }
        )+
    };
}

impl_final_fixed!(
    (Sha2_224, 28),
    (Sha2_256, 32),
    (Sha2_384, 48),
    (Sha2_512, 64),
    (Sha3_224, 28),
    (Sha3_256, 32),
    (Sha3_384, 48),
    (Sha3_512, 64),
);

impl_final_xof!(Shake128, Shake256);
