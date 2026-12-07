//! Kalyna round functions (encryption and decryption).
//!
//! This module exposes the individual cipher operations defined by the
//! Kalyna specification: the round key operations ([`add_round_key`],
//! [`sub_round_key`], [`xor_round_key`]), the state transformations
//! ([`sub_bytes`], [`shift_rows`], [`mix_columns`] and their inverses),
//! and the full [`encrypt`]/[`decrypt`] entry points.
//!
//! All functions are generic over the block size `B`, so the same code
//! serves Kalyna-128, Kalyna-256 and Kalyna-512.

use cipher::{
    Block, BlockSizeUser,
    array::{Array, ArraySize},
    inout::InOut,
};

use crate::consts::*;

/// Encrypts a single block using the expanded round keys.
///
/// Performs the initial key addition, the standard rounds
/// (SubBytes, ShiftRows, MixColumns, XORRoundKey) and the final round
/// (SubBytes, ShiftRows, MixColumns, AddRoundKey) as defined in the
/// Kalyna specification.
pub(crate) fn encrypt<L: ArraySize, B: BlockSizeUser>(
    keys: &Array<Array<u8, B::BlockSize>, L>,
    mut block: InOut<'_, '_, Block<B>>,
) {
    let mut b = block.clone_in();
    let nb_rounds = keys.len();

    add_round_key::<B::BlockSize>(&keys[0], &mut b);

    for key in keys[1..nb_rounds - 1].iter() {
        sub_bytes::<B::BlockSize>(&mut b);
        shift_rows::<B::BlockSize>(&mut b);
        mix_columns::<B::BlockSize>(&mut b);
        xor_round_key::<B::BlockSize>(key, &mut b);
    }

    sub_bytes::<B::BlockSize>(&mut b);
    shift_rows::<B::BlockSize>(&mut b);
    mix_columns::<B::BlockSize>(&mut b);
    add_round_key::<B::BlockSize>(&keys[nb_rounds - 1], &mut b);

    block.get_out().copy_from_slice(&b);
}

/// Decrypts a single block using the expanded round keys.
///
/// Inverse of [`encrypt`]: applies the final SubRoundKey first, then the
/// inverse rounds (InvMixColumns, InvShiftRows, InvSubBytes,
/// XORRoundKey) and finishes with the initial SubRoundKey.
pub(crate) fn decrypt<L: ArraySize, B: BlockSizeUser>(
    keys: &Array<Array<u8, B::BlockSize>, L>,
    mut block: InOut<'_, '_, Block<B>>,
) {
    let mut b = block.clone_in();
    let nb_rounds = keys.len();

    sub_round_key::<B::BlockSize>(&keys[nb_rounds - 1], &mut b);
    inv_mix_columns::<B::BlockSize>(&mut b);
    inv_shift_rows::<B::BlockSize>(&mut b);
    inv_sub_bytes::<B::BlockSize>(&mut b);

    for key in keys[1..nb_rounds - 1].iter().rev() {
        xor_round_key::<B::BlockSize>(key, &mut b);
        inv_mix_columns::<B::BlockSize>(&mut b);
        inv_shift_rows::<B::BlockSize>(&mut b);
        inv_sub_bytes::<B::BlockSize>(&mut b);
    }

    sub_round_key::<B::BlockSize>(&keys[0], &mut b);

    block.get_out().copy_from_slice(&b);
}

/// SubBytes: applies the four encryption S-boxes to the block byte-wise.
pub(crate) fn sub_bytes<A: ArraySize>(block: &mut Array<u8, A>) {
    for chunk in block.chunks_exact_mut(4) {
        chunk[0] = SBOXES_ENC[0][chunk[0] as usize];
        chunk[1] = SBOXES_ENC[1][chunk[1] as usize];
        chunk[2] = SBOXES_ENC[2][chunk[2] as usize];
        chunk[3] = SBOXES_ENC[3][chunk[3] as usize];
    }
}

/// Inverse SubBytes: applies the four decryption S-boxes to the block.
pub(crate) fn inv_sub_bytes<A: ArraySize>(block: &mut Array<u8, A>) {
    for chunk in block.chunks_exact_mut(4) {
        chunk[0] = SBOXES_DEC[0][chunk[0] as usize];
        chunk[1] = SBOXES_DEC[1][chunk[1] as usize];
        chunk[2] = SBOXES_DEC[2][chunk[2] as usize];
        chunk[3] = SBOXES_DEC[3][chunk[3] as usize];
    }
}

/// ShiftRows: cyclically shifts the rows of the state (viewed as an
/// 8 × c byte matrix with c = block length / 8) by the row-dependent
/// amounts defined in the Kalyna specification.
pub(crate) fn shift_rows<A: ArraySize>(block: &mut Array<u8, A>) {
    let len = block.len();
    let c = len / 8;
    let mut new_block = Array::<u8, A>::default();
    let mut shift = 0;

    for row in 0..8 {
        if row != 0 && row % (8 / c) == 0 {
            shift += 1
        }
        for col in 0..c {
            new_block[8 * ((col + shift) % c) + row] = block[8 * col + row];
        }
    }
    block.copy_from_slice(&new_block);
}

/// Inverse ShiftRows: shifts the rows back by the same amounts.
pub(crate) fn inv_shift_rows<A: ArraySize>(block: &mut Array<u8, A>) {
    let len = block.len();
    let c = len / 8;
    let mut new_block = Array::<u8, A>::default();
    let mut shift = 0;

    for row in 0..8 {
        if row != 0 && row % (8 / c) == 0 {
            shift += 1
        }
        for col in 0..c {
            new_block[8 * ((col.wrapping_sub(shift)) % c) + row] = block[8 * col + row];
        }
    }
    block.copy_from_slice(&new_block);
}

/// MixColumns: multiplies the state by the Kalyna MDS matrix over GF(2^8).
pub(crate) fn mix_columns<A: ArraySize>(block: &mut Array<u8, A>) {
    multiply_matrix::<A>(block, MDS_MATRIX);
}

/// Inverse MixColumns: multiplies the state by the inverse MDS matrix.
pub(crate) fn inv_mix_columns<A: ArraySize>(block: &mut Array<u8, A>) {
    multiply_matrix::<A>(block, MDS_INV_MATRIX);
}

/// Multiplies the state (viewed as an 8 × n byte matrix, n = block
/// length) by the given 8 × 8 matrix over GF(2^8), column by column.
pub(crate) fn multiply_matrix<A: ArraySize>(block: &mut Array<u8, A>, matrix: [u8; 64]) {
    let mut new_block = Array::<u8, A>::default();
    let mut res: u8;

    for row in 0..8 {
        for col in 0..block.len() / 8 {
            res = 0;
            for i in 0..8 {
                res ^= gf_multiplication(matrix[8 * i + row], block[8 * col + i]);
            }
            new_block[8 * col + row] = res;
        }
    }
    block.copy_from_slice(&new_block);
}

/// Multiplies two elements of the Galois field GF(2^8) over the
/// irreducible polynomial P(x) = x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
pub fn gf_multiplication(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        r ^= a & ((b & 1) as u8 * 0xFF);
        a = xmul(a);
        b >>= 1;
    }
    r
}

/// Multiplies an element of GF(2^8) by `x` (i.e. by 0x02), reducing
/// modulo P(x) = x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
pub(crate) fn xmul(w: u8) -> u8 {
    let mask = (w >> 7) as u8 * 0xFF;
    (w << 1) ^ (mask & 0x1D)
}

/// AddRoundKey: adds `key` to `block` per 8-byte word modulo 2^64
/// (little-endian words).
pub(crate) fn add_round_key<A: ArraySize>(key: &Array<u8, A>, block: &mut Array<u8, A>) {
    assert_eq!(key.len(), block.len());

    for (bw, kw) in block.chunks_exact_mut(8).zip(key.chunks_exact(8)) {
        let w = u64::from_le_bytes(bw.try_into().unwrap());
        let k = u64::from_le_bytes(kw.try_into().unwrap());
        bw.copy_from_slice(&w.wrapping_add(k).to_le_bytes());
    }
}

/// SubRoundKey: subtracts `key` from `block` per 8-byte word modulo 2^64.
pub(crate) fn sub_round_key<A: ArraySize>(key: &Array<u8, A>, block: &mut Array<u8, A>) {
    assert_eq!(key.len(), block.len());

    for (bw, kw) in block.chunks_exact_mut(8).zip(key.chunks_exact(8)) {
        let w = u64::from_le_bytes(bw.try_into().unwrap());
        let k = u64::from_le_bytes(kw.try_into().unwrap());
        bw.copy_from_slice(&w.wrapping_sub(k).to_le_bytes());
    }
}

/// XORRoundKey: XORs `key` into `block` byte-wise.
pub(crate) fn xor_round_key<A: ArraySize>(key: &Array<u8, A>, block: &mut Array<u8, A>) {
    let len = key.len();
    assert!(len == block.len());
    for i in 0..len {
        block[i] = block[i] ^ key[i]
    }
}
