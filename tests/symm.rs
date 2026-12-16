//! Known-answer, streaming and tamper tests for the symmetric ciphers.
//!
//! Vectors: NIST GCM spec test cases 2/3/4/14, NIST SP 800-38A (CTR),
//! RFC 8439 (ChaCha20, ChaCha20-Poly1305).

mod common;
use common::{arr, hex};
use tiny_symmetric::error::Error;
use tiny_symmetric::symm::{
    cipher::*,
    crypter::{Iv, Key, Tag},
    inout::InOutBuf,
    *,
};

/// Runs a GCM-style AEAD known-answer test: encrypt, compare, decrypt, then
/// check that tampering with tag / ciphertext / AAD is rejected.
macro_rules! aead_kat {
    ($name:ident, $enc:ty, $dec:ty, $c:ty,
     key: $key:expr, iv: $iv:expr, aad: $aad:expr, pt: $pt:expr, ct: $ct:expr, tag: $tag:expr) => {
        #[test]
        fn $name() {
            let key: Key<$c> = arr($key);
            let iv: Iv<$c> = arr($iv);
            let aad = hex($aad);
            let pt = hex($pt);

            let mut buf = pt.clone();
            let mut tag = Tag::<$c>::default();
            <$enc>::encrypt_detached(&key, &iv, Some(&aad[..]), InOutBuf::from(&mut buf[..]), &mut tag)
                .unwrap();
            assert_eq!(buf, hex($ct), "ciphertext");
            assert_eq!(tag.as_slice(), &hex($tag)[..], "tag");

            // Round trip.
            let mut dec = buf.clone();
            <$dec>::decrypt_detached(&key, &iv, Some(&aad[..]), InOutBuf::from(&mut dec[..]), &tag)
                .unwrap();
            assert_eq!(dec, pt);

            // Tampered tag.
            let mut bad_tag = tag.clone();
            bad_tag[0] ^= 1;
            let mut tmp = buf.clone();
            assert!(matches!(<$dec>::decrypt_detached(&key, &iv, Some(&aad[..]), InOutBuf::from(&mut tmp[..]), &bad_tag), Err(Error::AuthenticationFailed)));

            // Tampered ciphertext.
            if !buf.is_empty() {
                let mut bad_ct = buf.clone();
                bad_ct[0] ^= 1;
                assert!(matches!(<$dec>::decrypt_detached(&key, &iv, Some(&aad[..]), InOutBuf::from(&mut bad_ct[..]), &tag), Err(Error::AuthenticationFailed)));
            }

            // Tampered AAD.
            let mut bad_aad = aad.clone();
            bad_aad.push(0);
            let mut tmp = buf.clone();
            assert!(matches!(<$dec>::decrypt_detached(&key, &iv, Some(&bad_aad[..]), InOutBuf::from(&mut tmp[..]), &tag), Err(Error::AuthenticationFailed)));
        }
    };
}

aead_kat!(
    aes128_gcm_empty, Aes128GcmEnc, Aes128GcmDec, Aes128Gcm,
    key: "00000000000000000000000000000000", iv: "000000000000000000000000",
    aad: "", pt: "", ct: "", tag: "58e2fccefa7e3061367f1d57a4e7455a"
);

aead_kat!(
    aes128_gcm_case2, Aes128GcmEnc, Aes128GcmDec, Aes128Gcm,
    key: "00000000000000000000000000000000", iv: "000000000000000000000000",
    aad: "", pt: "00000000000000000000000000000000",
    ct: "0388dace60b6a392f328c2b971b2fe78", tag: "ab6e47d42cec13bdf53a67b21257bddf"
);

aead_kat!(
    aes128_gcm_case3, Aes128GcmEnc, Aes128GcmDec, Aes128Gcm,
    key: "feffe9928665731c6d6a8f9467308308", iv: "cafebabefacedbaddecaf888",
    aad: "",
    pt: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
    ct: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
    tag: "4d5c2af327cd64a62cf35abd2ba6fab4"
);

aead_kat!(
    aes128_gcm_case4_aad, Aes128GcmEnc, Aes128GcmDec, Aes128Gcm,
    key: "feffe9928665731c6d6a8f9467308308", iv: "cafebabefacedbaddecaf888",
    aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
    pt: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    ct: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
    tag: "5bc94fbc3221a5db94fae95ae7121a47"
);

aead_kat!(
    aes256_gcm_case14, Aes256GcmEnc, Aes256GcmDec, Aes256Gcm,
    key: "0000000000000000000000000000000000000000000000000000000000000000",
    iv: "000000000000000000000000",
    aad: "", pt: "00000000000000000000000000000000",
    ct: "cea7403d4d606b6e074ec5d3baf39d18", tag: "d0d1c8a799996bf0265b98b5d48ab919"
);

aead_kat!(
    chacha20_poly1305_rfc8439, Chacha20Poly1305Enc, Chacha20Poly1305Dec, Chacha20Poly1305,
    key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    iv: "070000004041424344454647",
    aad: "50515253c0c1c2c3c4c5c6c7",
    pt: "4c616469657320616e642047656e746c656d656e206f662074686520636c6173
         73206f66202739393a204966204920636f756c64206f666665722079 6f75206f
         6e6c79206f6e652074697020666f722074686520667574757265 2c2073756e73
         637265656e20776f756c642062652069742e",
    ct: "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
         3ff4def08e4b7a9de576d26586cec64b6116",
    tag: "1ae10b594f09e26a7e902ecbd0600691"
);

/// Splits `data` into pieces of the given (cycling) sizes.
fn chunked<'a>(data: &'a mut [u8], sizes: &[usize]) -> Vec<&'a mut [u8]> {
    let mut out = Vec::new();
    let mut rest = data;
    let mut i = 0;
    while !rest.is_empty() {
        let n = sizes[i % sizes.len()].min(rest.len());
        let (head, tail) = rest.split_at_mut(n);
        out.push(head);
        rest = tail;
        i += 1;
    }
    out
}

#[test]
fn gcm_streaming_matches_one_shot_for_any_chunking() {
    let key: Key<Aes128Gcm> = arr("feffe9928665731c6d6a8f9467308308");
    let iv: Iv<Aes128Gcm> = arr("cafebabefacedbaddecaf888");
    let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();

    // Reference: one-shot.
    let mut expected_ct = pt.clone();
    let mut expected_tag = Tag::<Aes128Gcm>::default();
    Aes128GcmEnc::encrypt_detached(
        &key,
        &iv,
        Some(&aad[..]),
        InOutBuf::from(&mut expected_ct[..]),
        &mut expected_tag,
    )
    .unwrap();

    for sizes in [&[1usize][..], &[7, 16, 3], &[64], &[1000], &[5, 1, 999]] {
        // Encrypt in chunks, AAD split in two.
        let mut enc = Aes128GcmEnc::new(&key, &iv).unwrap();
        enc.update_aad(&aad[..7]).unwrap();
        enc.update_aad(&aad[7..]).unwrap();
        let mut ct = pt.clone();
        for chunk in chunked(&mut ct, sizes) {
            enc.update(InOutBuf::from(chunk)).unwrap();
        }
        enc.finalize().unwrap();
        let mut tag = Tag::<Aes128Gcm>::default();
        enc.get_tag(&mut tag).unwrap();
        assert_eq!(ct, expected_ct, "ciphertext, chunks {sizes:?}");
        assert_eq!(tag, expected_tag, "tag, chunks {sizes:?}");

        // Decrypt in chunks.
        let mut dec = Aes128GcmDec::new(&key, &iv).unwrap();
        dec.update_aad(&aad).unwrap();
        let mut out = ct.clone();
        for chunk in chunked(&mut out, sizes) {
            dec.update(InOutBuf::from(chunk)).unwrap();
        }
        dec.set_tag(&tag).unwrap();
        dec.finalize().unwrap();
        assert_eq!(out, pt, "plaintext, chunks {sizes:?}");
    }
}

#[test]
fn gcm_streaming_rejects_wrong_tag() {
    let key = Key::<Aes256Gcm>::default();
    let iv = Iv::<Aes256Gcm>::default();
    let mut enc = Aes256GcmEnc::new(&key, &iv).unwrap();
    let mut data = *b"some secret data";
    enc.update(InOutBuf::from(&mut data[..])).unwrap();
    enc.finalize().unwrap();
    let mut tag = Tag::<Aes256Gcm>::default();
    enc.get_tag(&mut tag).unwrap();
    tag[15] ^= 0x80;

    let mut dec = Aes256GcmDec::new(&key, &iv).unwrap();
    dec.update(InOutBuf::from(&mut data[..])).unwrap();
    dec.set_tag(&tag).unwrap();
    assert!(matches!(dec.finalize(), Err(Error::AuthenticationFailed)));
}

#[test]
fn out_of_place_matches_in_place() {
    let key = Key::<Aes256Gcm>::default();
    let iv = Iv::<Aes256Gcm>::default();
    let pt = b"out of place encryption test".to_vec();

    let mut in_place = pt.clone();
    let mut tag1 = Tag::<Aes256Gcm>::default();
    Aes256GcmEnc::encrypt_detached(&key, &iv, None, InOutBuf::from(&mut in_place[..]), &mut tag1)
        .unwrap();

    let mut out = vec![0u8; pt.len()];
    let mut tag2 = Tag::<Aes256Gcm>::default();
    Aes256GcmEnc::encrypt_detached(
        &key,
        &iv,
        None,
        InOutBuf::new(&pt, &mut out).unwrap(),
        &mut tag2,
    )
    .unwrap();

    assert_eq!(in_place, out);
    assert_eq!(tag1, tag2);
}

#[test]
fn aes_ctr_sp800_38a() {
    let iv128: Iv<Aes128Ctr> = arr("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let key128: Key<Aes128Ctr> = arr("2b7e151628aed2a6abf7158809cf4f3c");
    let pt = hex("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51");
    let ct = hex("874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff");

    let mut buf = pt.clone();
    Aes128CtrEnc::apply_keystream(&key128, &iv128, InOutBuf::from(&mut buf[..])).unwrap();
    assert_eq!(buf, ct);
    Aes128CtrDec::apply_keystream(&key128, &iv128, InOutBuf::from(&mut buf[..])).unwrap();
    assert_eq!(buf, pt);

    // Streaming with awkward chunk sizes gives the same keystream.
    let mut enc = Aes128CtrEnc::new(&key128, &iv128).unwrap();
    let mut buf = pt.clone();
    for chunk in chunked(&mut buf, &[3, 20, 1]) {
        enc.update(InOutBuf::from(chunk)).unwrap();
    }
    enc.finalize().unwrap();
    assert_eq!(buf, ct);

    // AES-256.
    let key256: Key<Aes256Ctr> =
        arr("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let iv256: Iv<Aes256Ctr> = arr("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let mut buf = hex("6bc1bee22e409f96e93d7e117393172a");
    Aes256CtrEnc::apply_keystream(&key256, &iv256, InOutBuf::from(&mut buf[..])).unwrap();
    assert_eq!(buf, hex("601ec313775789a5b7a7f504bbf3d228"));
}

#[test]
fn chacha20_rfc8439_first_block() {
    // RFC 8439 section 2.4.2, first 16 bytes. OpenSSL's IV is the 32-bit
    // little-endian counter (1) followed by the 96-bit nonce.
    let key: Key<Chacha20> =
        arr("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let iv: Iv<Chacha20> = arr("01000000 000000000000004a00000000");
    let mut buf = b"Ladies and Gentl".to_vec();
    Chacha20Enc::apply_keystream(&key, &iv, InOutBuf::from(&mut buf[..])).unwrap();
    assert_eq!(buf, hex("6e2e359a2568f98041ba0728dd0d6981"));
    Chacha20Dec::apply_keystream(&key, &iv, InOutBuf::from(&mut buf[..])).unwrap();
    assert_eq!(buf, b"Ladies and Gentl");
}

#[test]
fn empty_input_is_fine() {
    let key = Key::<Aes128Gcm>::default();
    let iv = Iv::<Aes128Gcm>::default();
    let mut empty: [u8; 0] = [];
    let mut tag = Tag::<Aes128Gcm>::default();
    Aes128GcmEnc::encrypt_detached(&key, &iv, None, InOutBuf::from(&mut empty[..]), &mut tag).unwrap();
    assert_eq!(tag.as_slice(), &hex("58e2fccefa7e3061367f1d57a4e7455a")[..]);
}

#[test]
fn reinit_reuses_context_with_new_iv() {
    let key: Key<Aes128Gcm> = arr("feffe9928665731c6d6a8f9467308308");
    let iv1: Iv<Aes128Gcm> = arr("cafebabefacedbaddecaf888");
    let iv2: Iv<Aes128Gcm> = arr("000102030405060708090a0b");
    let pt: Vec<u8> = (0..100u8).collect();

    // Reference for the second message, from a fresh context.
    let mut expected = pt.clone();
    let mut expected_tag = Tag::<Aes128Gcm>::default();
    Aes128GcmEnc::encrypt_detached(&key, &iv2, None, InOutBuf::from(&mut expected[..]), &mut expected_tag).unwrap();

    let mut enc = Aes128GcmEnc::new(&key, &iv1).unwrap();
    let mut first = pt.clone();
    enc.update(InOutBuf::from(&mut first[..])).unwrap();
    enc.finalize().unwrap();

    enc.reinit(&iv2).unwrap();
    let mut second = pt.clone();
    enc.update(InOutBuf::from(&mut second[..])).unwrap();
    enc.finalize().unwrap();
    let mut tag = Tag::<Aes128Gcm>::default();
    enc.get_tag(&mut tag).unwrap();

    assert_eq!(second, expected);
    assert_eq!(tag, expected_tag);
}

#[test]
fn reinit_works_for_ctr() {
    let key: Key<Aes128Ctr> = arr("2b7e151628aed2a6abf7158809cf4f3c");
    let iv: Iv<Aes128Ctr> = arr("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let mut enc = Aes128CtrEnc::new(&key, &iv).unwrap();
    let mut junk = [0u8; 40];
    enc.update(InOutBuf::from(&mut junk[..])).unwrap();
    enc.reinit(&iv).unwrap();
    let mut buf = hex("6bc1bee22e409f96e93d7e117393172a");
    enc.update(InOutBuf::from(&mut buf[..])).unwrap();
    assert_eq!(buf, hex("874d6191b620e3261bef6864990db6ce"));
}

#[test]
fn try_clone_forks_mid_message_state() {
    let key = Key::<Aes256Gcm>::default();
    let iv = Iv::<Aes256Gcm>::default();
    let pt: Vec<u8> = (0..200u8).collect();

    let mut a = Aes256GcmEnc::new(&key, &iv).unwrap();
    let mut buf_a = pt.clone();
    a.update(InOutBuf::from(&mut buf_a[..90])).unwrap();

    let mut b = a.try_clone().unwrap();
    let mut buf_b = buf_a.clone();

    a.update(InOutBuf::from(&mut buf_a[90..])).unwrap();
    b.update(InOutBuf::from(&mut buf_b[90..])).unwrap();
    a.finalize().unwrap();
    b.finalize().unwrap();
    let (mut ta, mut tb) = (Tag::<Aes256Gcm>::default(), Tag::<Aes256Gcm>::default());
    a.get_tag(&mut ta).unwrap();
    b.get_tag(&mut tb).unwrap();

    assert_eq!(buf_a, buf_b);
    assert_eq!(ta, tb);
}

#[test]
fn crypter_is_send_and_debug_hides_state() {
    fn assert_send<T: Send>() {}
    assert_send::<Aes256GcmEnc>();
    assert_send::<Chacha20Dec>();
    let c = Aes128GcmEnc::new(&Key::<Aes128Gcm>::default(), &Iv::<Aes128Gcm>::default()).unwrap();
    assert_eq!(format!("{c:?}"), "Crypter { .. }");
}
