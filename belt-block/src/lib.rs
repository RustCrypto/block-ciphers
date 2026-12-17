//! Pure Rust implementation of the [BelT] block cipher specified in
//! [STB 34.101.31-2020].
//!
//! # ⚠️ Security Warning: Hazmat!
//!
//! This crate implements only the low-level block cipher function, and is intended
//! for use for implementing higher-level constructions *only*. It is NOT
//! intended for direct use in applications.
//!
//! USE AT YOUR OWN RISK!
//!
//! [BelT]: https://ru.wikipedia.org/wiki/BelT
//! [STB 34.101.31-2020]: http://apmi.bsu.by/assets/files/std/belt-spec371.pdf

#![no_std]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

#[cfg(feature = "cipher")]
pub use cipher;

use crate::consts::{H5, H13, H21, H29};
use core::{mem::swap, num::Wrapping};

#[cfg(feature = "cipher")]
mod cipher_impl;
mod consts;

#[cfg(feature = "cipher")]
pub use cipher_impl::BeltBlock;

macro_rules! g {
    ($($name:ident: ($a:expr, $b:expr, $c:expr, $d:expr)),+) => {
        $(
            #[inline]
            fn $name(Wrapping(u): Wrapping<u32>) -> Wrapping<u32> {
                Wrapping($a[((u >> 24) & 0xFF) as usize]
                    ^ $b[((u >> 16) & 0xFF) as usize]
                    ^ $c[((u >> 8) & 0xFF) as usize]
                    ^ $d[(u & 0xFF) as usize])
            }
        )+
    }
}

g!(
    g5: (H29, H21, H13, H5),
    g13: (H5, H29, H21, H13),
    g21: (H13, H5, H29, H21)
);

#[inline(always)]
fn key_idx(key: &[u32; 8], i: u8, delta: usize) -> Wrapping<u32> {
    Wrapping(key[(7 * usize::from(i) - delta - 1) % 8])
}

/// Raw BelT block encryption function used for implementation of higher-level algorithms.
#[inline(always)]
#[allow(clippy::doc_markdown)]
#[must_use]
pub fn belt_block_raw(x: [u32; 4], key: &[u32; 8]) -> [u32; 4] {
    let mut a = Wrapping(x[0]);
    let mut b = Wrapping(x[1]);
    let mut c = Wrapping(x[2]);
    let mut d = Wrapping(x[3]);

    // Step 5
    for i in 1..9 {
        // 5.1) b ← b ⊕ G₅(a ⊞ k[7i-6])
        b ^= g5(a + key_idx(key, i, 6));
        // 5.2) c ← c ⊕ G₂₁(d ⊞ k[7i-5])
        c ^= g21(d + key_idx(key, i, 5));
        // 5.3) a ← a ⊟ G₁₃(b ⊞ k[7i-4])
        a -= g13(b + key_idx(key, i, 4));
        // 5.4) e ← G₂₁(b ⊞ c ⊞ k[7i-3]) ⊕ ⟨i⟩₃₂ ;
        let e = g21(b + c + key_idx(key, i, 3)) ^ Wrapping(u32::from(i));
        // 5.5) b ← b ⊞ e
        b += e;
        // 5.6) c ← c ⊟ e
        c -= e;
        // 5.7) d ← d ⊞ G₁₃(c ⊞ 𝑘[7i-2])
        d += g13(c + key_idx(key, i, 2));
        // 5.8) b ← b ⊕ G₂₁(a ⊞ 𝑘[(7i-1])
        b ^= g21(a + key_idx(key, i, 1));
        // 5.9) c ← c ⊕ G₅(d ⊞ 𝑘[7i])
        c ^= g5(d + key_idx(key, i, 0));
        // 5.10) a ↔ b
        swap(&mut a, &mut b);
        // 5.11) c ↔ d
        swap(&mut c, &mut d);
        // 5.12) b ↔ c
        swap(&mut b, &mut c);
    }

    // Step 6
    [b.0, d.0, a.0, c.0]
}

const BLOCK_SIZE: usize = 16;
type Block = [u8; BLOCK_SIZE];

/// Wide block encryption as described in section 6.2.3 of the standard.
///
/// # Errors
/// If `data` is smaller than 32 bytes.
#[inline]
pub fn belt_wblock_enc(data: &mut [u8], key: &[u32; 8]) -> Result<(), InvalidLengthError> {
    if data.len() < 2 * BLOCK_SIZE {
        return Err(InvalidLengthError);
    }

    let len = data.len();
    let n = len.div_ceil(BLOCK_SIZE);
    for i in 1..(2 * n + 1) {
        let (chunks, _) = data[..len - 1].as_chunks();
        let s = chunks.iter().fold(Block::default(), xor);

        data.copy_within(BLOCK_SIZE.., 0);
        let (tail1, tail2) = data[len - 2 * BLOCK_SIZE..].split_at_mut(BLOCK_SIZE);
        tail2.copy_from_slice(&s);

        let s = belt_block_raw(read_u32_le(&s), key);
        let mut st = [0u8; 16];
        write_u32_le(&s, &mut st);

        xor_set(tail1, &st);
        xor_set(tail1, &i.to_le_bytes());
    }

    Ok(())
}

/// Wide block decryption as described in section 6.2.4 of the standard.
///
/// # Errors
/// If `data` is smaller than 32 bytes.
#[inline]
#[allow(clippy::unwrap_in_result, clippy::missing_panics_doc)]
pub fn belt_wblock_dec(data: &mut [u8], key: &[u32; 8]) -> Result<(), InvalidLengthError> {
    if data.len() < 2 * BLOCK_SIZE {
        return Err(InvalidLengthError);
    }

    let len = data.len();
    let n = len.div_ceil(BLOCK_SIZE);
    for i in (1..(2 * n + 1)).rev() {
        let tail_pos = len - BLOCK_SIZE;
        let s = Block::try_from(&data[tail_pos..]).expect("slice has correct length");
        data.copy_within(..tail_pos, BLOCK_SIZE);

        let s_enc = belt_block_raw(read_u32_le(&s), key);
        let mut st = [0u8; 16];
        write_u32_le(&s_enc, &mut st);

        xor_set(&mut data[tail_pos..], &st);
        xor_set(&mut data[tail_pos..], &i.to_le_bytes());

        let (chunks, _tail) = data[..len - 1].as_chunks();
        let r1 = chunks[1..].iter().fold(s, xor);
        data[..BLOCK_SIZE].copy_from_slice(&r1);
    }
    Ok(())
}

/// Error used when data smaller than 32 bytes is passed to the `belt-wblock` functions.
#[derive(Debug, Copy, Clone)]
pub struct InvalidLengthError;

/// Helper function for transforming keys and blocks from a byte array
/// to an array of `u32`s.
///
/// # Panics
/// If length of `src` is not equal to `4 * N`.
#[inline(always)]
fn read_u32_le<const N: usize>(src: &[u8]) -> [u32; N] {
    assert_eq!(size_of_val(src), size_of::<[u32; N]>());
    let (src_chunks, tail) = src.as_chunks();
    assert!(tail.is_empty());
    core::array::from_fn(|i| u32::from_le_bytes(src_chunks[i]))
}

#[inline(always)]
fn write_u32_le(src: &[u32; 4], dst: &mut [u8; 16]) {
    let (dst_chunks, tail) = dst.as_chunks_mut();
    assert!(tail.is_empty());
    for (src, dst) in src.iter().zip(dst_chunks) {
        *dst = src.to_le_bytes();
    }
}

#[inline(always)]
fn xor_set(block: &mut [u8], val: &[u8]) {
    block.iter_mut().zip(val.iter()).for_each(|(a, b)| *a ^= b);
}

#[inline(always)]
fn xor(mut block: Block, val: &[u8; BLOCK_SIZE]) -> Block {
    block.iter_mut().zip(val.iter()).for_each(|(a, b)| *a ^= b);
    block
}
