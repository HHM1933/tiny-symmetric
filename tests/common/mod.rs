#![allow(dead_code)]

use tiny_symmetric::symm::hybrid_array::{Array, ArraySize};

pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn arr<N: ArraySize>(s: &str) -> Array<u8, N> {
    Array::<u8, N>::try_from(hex(s).as_slice()).unwrap()
}
