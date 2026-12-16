//! AES-256-GCM throughput: tiny-symmetric (OpenSSL) vs the `aes-gcm` crate.
//!
//! Run with `cargo bench`.

use aes_gcm::{
    Aes256Gcm as RustCryptoGcm, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use tiny_symmetric::symm::{
    Aes256GcmEnc,
    cipher::Aes256Gcm,
    crypter::{Iv, Key, Tag},
    inout::InOutBuf,
};

fn bench_gcm(c: &mut Criterion) {
    let mut group = c.benchmark_group("aes256-gcm-encrypt");
    for size in [16usize, 64, 1024, 16 * 1024, 1024 * 1024] {
        group.throughput(Throughput::Bytes(size as u64));
        let mut buf = vec![0u8; size];

        let key = Key::<Aes256Gcm>::default();
        let iv = Iv::<Aes256Gcm>::default();
        group.bench_with_input(BenchmarkId::new("tiny-symmetric", size), &size, |b, _| {
            let mut tag = Tag::<Aes256Gcm>::default();
            b.iter(|| {
                Aes256GcmEnc::encrypt_detached(
                    &key,
                    &iv,
                    None,
                    InOutBuf::from(&mut buf[..]),
                    &mut tag,
                )
                .unwrap();
            })
        });

        // Same message size, but reusing one context via `reinit` (what a
        // layer sending many messages under one key would do). Reusing the
        // IV here is for benchmarking only.
        group.bench_with_input(BenchmarkId::new("tiny-symmetric (reinit)", size), &size, |b, _| {
            let mut enc = Aes256GcmEnc::new(&key, &iv).unwrap();
            let mut tag = Tag::<Aes256Gcm>::default();
            b.iter(|| {
                enc.reinit(&iv).unwrap();
                enc.update(InOutBuf::from(&mut buf[..])).unwrap();
                enc.finalize().unwrap();
                enc.get_tag(&mut tag).unwrap();
            })
        });

        let cipher = RustCryptoGcm::new(&[0u8; 32].into());
        let nonce = Nonce::from([0u8; 12]);
        group.bench_with_input(BenchmarkId::new("aes-gcm", size), &size, |b, _| {
            b.iter(|| {
                cipher
                    .encrypt_in_place_detached(&nonce, b"", &mut buf)
                    .unwrap()
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_gcm);
criterion_main!(benches);
