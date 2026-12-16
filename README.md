# tiny-symmetric

Small, allocation-free, `no_std` wrappers around OpenSSL's `EVP` symmetric
ciphers (and, behind the `hash` feature, digests), built on `openssl-sys`.

It is a **low-level building block** for people writing their own
abstraction layer, not a misuse-resistant high-level API.

## Algorithms

| Kind | Algorithms |
|------|------------|
| AEAD | AES-{128,192,256}-GCM, ChaCha20-Poly1305 |
| Stream | AES-{128,192,256}-CTR, ChaCha20 |
| Digest (`hash` feature) | SHA-2 (224/256/384/512), SHA-3 (224/256/384/512), SHAKE128/256 |

Key, IV and tag sizes are encoded in the types. The set of algorithms is
closed (the `Cipher`, `CipherMode` and `DigestAlgo` traits are sealed).

## Usage

See [`examples/stream_gcm.rs`](examples/stream_gcm.rs). For AEADs there is
both a streaming API (`new` → `update_aad`* → `update`* → `finalize` →
`get_tag`, or `set_tag` before `finalize` when decrypting) and one-shot
`encrypt_detached` / `decrypt_detached`.

## More API

- `Crypter::reinit(&iv)` / `Hasher::reset()` reuse a context for the next
  message (cheaper than building a new one).
- `try_clone()` forks a `Crypter` or `Hasher` mid-message.
- Stream ciphers (CTR, ChaCha20) use `apply_keystream`; AEADs use
  `encrypt_detached` / `decrypt_detached`.
- AEAD tag failures return `Error::AuthenticationFailed`.
- `Crypter` and `Hasher` are `Send` (not `Sync`).

## What the caller is responsible for

- **Never reuse an IV/nonce** with the same key.
- Call `update_aad` **before** `update`; call order is checked by OpenSSL at
  run time, not by the type system.
- On AEAD decryption the output is **unauthenticated until `finalize`
  succeeds**. It is not wiped on failure; discard it yourself.
- `Chacha20`'s 16-byte IV is a 4-byte little-endian counter followed by the
  12-byte nonce.

## Testing and benchmarks

```sh
cargo test --all-features   # known-answer, streaming and tamper tests
cargo bench                 # vs the `aes-gcm` crate
cargo run --example stream_gcm
```

## License

MIT OR Apache-2.0
