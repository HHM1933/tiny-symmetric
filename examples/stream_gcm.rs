//! Streaming AES-256-GCM: encrypt a message in pieces, then decrypt it.
//!
//! Run with `cargo run --example stream_gcm`.

use tiny_symmetric::symm::{
    Aes256GcmDec, Aes256GcmEnc,
    cipher::Aes256Gcm,
    crypter::{Iv, Key, Tag},
    inout::InOutBuf,
};

fn main() {
    // In real code: a random key, and a *unique* IV for every message.
    let key = Key::<Aes256Gcm>::default();
    let iv = Iv::<Aes256Gcm>::default();

    let mut message = *b"stream me in several pieces, please";

    // --- encrypt ---
    let mut enc = Aes256GcmEnc::new(&key, &iv).unwrap();
    enc.update_aad(b"header").unwrap(); // AAD first, before any data
    for chunk in message.chunks_mut(10) {
        enc.update(InOutBuf::from(chunk)).unwrap();
    }
    enc.finalize().unwrap();
    let mut tag = Tag::<Aes256Gcm>::default();
    enc.get_tag(&mut tag).unwrap();

    // --- decrypt ---
    let mut dec = Aes256GcmDec::new(&key, &iv).unwrap();
    dec.update_aad(b"header").unwrap();
    for chunk in message.chunks_mut(10) {
        dec.update(InOutBuf::from(chunk)).unwrap();
    }
    dec.set_tag(&tag).unwrap();
    // The plaintext is only trustworthy if this succeeds.
    dec.finalize().expect("authentication failed");

    println!("{}", core::str::from_utf8(&message).unwrap());
}
