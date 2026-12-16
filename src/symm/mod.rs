//! Symmetric ciphers: AES-GCM, AES-CTR, ChaCha20 and ChaCha20-Poly1305.
//!
//! Use the `*Enc` / `*Dec` aliases below. For AEADs they offer both a
//! streaming API (`new`, `update_aad`, `update`, `finalize`, `get_tag` /
//! `set_tag`) and one-shot `encrypt_detached` / `decrypt_detached`.

pub mod cipher;
pub mod crypter;
pub mod traits;
use cipher::*;
use crypter::*;

pub use hybrid_array;
pub use inout;

/// AES-128-GCM encryption.
pub type Aes128GcmEnc = Crypter<Aes128Gcm, Encrypt>;
/// AES-192-GCM encryption.
pub type Aes192GcmEnc = Crypter<Aes192Gcm, Encrypt>;
/// AES-256-GCM encryption.
pub type Aes256GcmEnc = Crypter<Aes256Gcm, Encrypt>;

/// AES-128-GCM decryption.
pub type Aes128GcmDec = Crypter<Aes128Gcm, Decrypt>;
/// AES-192-GCM decryption.
pub type Aes192GcmDec = Crypter<Aes192Gcm, Decrypt>;
/// AES-256-GCM decryption.
pub type Aes256GcmDec = Crypter<Aes256Gcm, Decrypt>;

/// AES-128-CTR encryption (unauthenticated).
pub type Aes128CtrEnc = Crypter<Aes128Ctr, Encrypt>;
/// AES-192-CTR encryption (unauthenticated).
pub type Aes192CtrEnc = Crypter<Aes192Ctr, Encrypt>;
/// AES-256-CTR encryption (unauthenticated).
pub type Aes256CtrEnc = Crypter<Aes256Ctr, Encrypt>;

/// AES-128-CTR decryption (unauthenticated).
pub type Aes128CtrDec = Crypter<Aes128Ctr, Decrypt>;
/// AES-192-CTR decryption (unauthenticated).
pub type Aes192CtrDec = Crypter<Aes192Ctr, Decrypt>;
/// AES-256-CTR decryption (unauthenticated).
pub type Aes256CtrDec = Crypter<Aes256Ctr, Decrypt>;

/// ChaCha20 encryption (unauthenticated).
pub type Chacha20Enc = Crypter<Chacha20, Encrypt>;
/// ChaCha20 decryption (unauthenticated).
pub type Chacha20Dec = Crypter<Chacha20, Decrypt>;

/// ChaCha20-Poly1305 encryption.
pub type Chacha20Poly1305Enc = Crypter<Chacha20Poly1305, Encrypt>;
/// ChaCha20-Poly1305 decryption.
pub type Chacha20Poly1305Dec = Crypter<Chacha20Poly1305, Decrypt>;
