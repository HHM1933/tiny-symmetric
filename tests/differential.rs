//! Differential tests: AES-256-GCM against the pure-Rust `aes-gcm` crate on
//! pseudo-random inputs of many shapes (deterministic, no extra deps).

use aes_gcm::{
    Aes256Gcm as Reference, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use tiny_symmetric::symm::{
    Aes256GcmDec, Aes256GcmEnc,
    cipher::Aes256Gcm,
    crypter::{Iv, Key, Tag},
    inout::InOutBuf,
};

/// Small xorshift generator: reproducible without pulling in `rand`.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn aes256_gcm_matches_reference_implementation() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let lengths = [0usize, 1, 15, 16, 17, 31, 32, 33, 255, 256, 1000, 4096, 10_007];
    let aad_lengths = [0usize, 1, 13, 16, 50];

    for &len in &lengths {
        for &aad_len in &aad_lengths {
            let key_bytes = rng.bytes(32);
            let iv_bytes = rng.bytes(12);
            let aad = rng.bytes(aad_len);
            let pt = rng.bytes(len);

            // Reference.
            let reference = Reference::new(key_bytes.as_slice().into());
            let mut ref_ct = pt.clone();
            let ref_tag = reference
                .encrypt_in_place_detached(Nonce::from_slice(&iv_bytes), &aad, &mut ref_ct)
                .unwrap();

            // tiny-symmetric, one-shot.
            let key = Key::<Aes256Gcm>::try_from(key_bytes.as_slice()).unwrap();
            let iv = Iv::<Aes256Gcm>::try_from(iv_bytes.as_slice()).unwrap();
            let mut ct = pt.clone();
            let mut tag = Tag::<Aes256Gcm>::default();
            Aes256GcmEnc::encrypt_detached(&key, &iv, Some(&aad[..]), InOutBuf::from(&mut ct[..]), &mut tag).unwrap();
            assert_eq!(ct, ref_ct, "ciphertext len={len} aad={aad_len}");
            assert_eq!(tag.as_slice(), ref_tag.as_slice(), "tag len={len} aad={aad_len}");

            // Decrypt with ours.
            let mut back = ct.clone();
            Aes256GcmDec::decrypt_detached(&key, &iv, Some(&aad[..]), InOutBuf::from(&mut back[..]), &tag).unwrap();
            assert_eq!(back, pt);

            // Streaming, with random chunk sizes.
            let mut enc = Aes256GcmEnc::new(&key, &iv).unwrap();
            enc.update_aad(&aad).unwrap();
            let mut streamed = pt.clone();
            let mut rest = &mut streamed[..];
            while !rest.is_empty() {
                let n = (rng.next() as usize % 97 + 1).min(rest.len());
                let (head, tail) = rest.split_at_mut(n);
                enc.update(InOutBuf::from(head)).unwrap();
                rest = tail;
            }
            enc.finalize().unwrap();
            let mut stream_tag = Tag::<Aes256Gcm>::default();
            enc.get_tag(&mut stream_tag).unwrap();
            assert_eq!(streamed, ref_ct, "streamed ciphertext len={len}");
            assert_eq!(stream_tag, tag, "streamed tag len={len}");
        }
    }
}
