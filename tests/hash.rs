#![cfg(feature = "hash")]
//! Known-answer tests for the digests (FIPS 180-4 / FIPS 202 examples).

mod common;
use common::hex;
use tiny_symmetric::hash::*;

#[test]
fn sha2() {
    let mut o = [0u8; 32];
    Sha2_256::hash(b"abc", &mut o).unwrap();
    assert_eq!(o.to_vec(), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    Sha2_256::hash(b"", &mut o).unwrap();
    assert_eq!(o.to_vec(), hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

    let mut o = [0u8; 64];
    Sha2_512::hash(b"abc", &mut o).unwrap();
    assert_eq!(
        o.to_vec(),
        hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    );
}

#[test]
fn sha3() {
    let mut o = [0u8; 32];
    Sha3_256::hash(b"abc", &mut o).unwrap();
    assert_eq!(o.to_vec(), hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
    Sha3_256::hash(b"", &mut o).unwrap();
    assert_eq!(o.to_vec(), hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"));
}

#[test]
fn shake() {
    let mut o = [0u8; 32];
    Shake128::hash(b"", &mut o).unwrap();
    assert_eq!(o.to_vec(), hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"));
    Shake256::hash(b"", &mut o).unwrap();
    assert_eq!(o.to_vec(), hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"));
}

#[test]
fn streaming_equals_one_shot() {
    let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    let mut one = [0u8; 32];
    Sha2_256::hash(&data, &mut one).unwrap();

    let mut h = Sha2_256::new().unwrap();
    for c in data.chunks(333) {
        h.update(c).unwrap();
    }
    let mut streamed = [0u8; 32];
    h.finalize(&mut streamed).unwrap();
    assert_eq!(one, streamed);
}

#[test]
fn reset_and_finalize_reset_reuse_the_context() {
    let mut h = Sha2_256::new().unwrap();
    h.update(b"garbage").unwrap();
    h.reset().unwrap();
    h.update(b"abc").unwrap();
    let mut o = [0u8; 32];
    h.finalize_reset(&mut o).unwrap();
    assert_eq!(o.to_vec(), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    // The hasher is now fresh again.
    h.finalize_reset(&mut o).unwrap();
    assert_eq!(o.to_vec(), hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
}

#[test]
fn try_clone_forks_state() {
    let mut a = Sha3_256::new().unwrap();
    a.update(b"a").unwrap();
    let mut b = a.try_clone().unwrap();
    a.update(b"bc").unwrap();
    b.update(b"bc").unwrap();
    let (mut oa, mut ob) = ([0u8; 32], [0u8; 32]);
    a.finalize(&mut oa).unwrap();
    b.finalize(&mut ob).unwrap();
    assert_eq!(oa, ob);
    assert_eq!(oa.to_vec(), hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
}

#[test]
fn hasher_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Sha2_512>();
    assert_send::<Shake256>();
}
