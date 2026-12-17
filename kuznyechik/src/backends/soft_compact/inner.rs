use crate::{
    Block, Key,
    consts::{P, P_INV},
    utils::{KEYGEN, l, l_inv},
};
use cipher::InOut;

pub(super) type RoundKeys = [u128; 10];

fn apply_sbox(block: u128, sbox: &[u8; 256]) -> u128 {
    let bytes = block.to_ne_bytes().map(|b| sbox[usize::from(b)]);
    u128::from_ne_bytes(bytes)
}

#[inline(always)]
fn lsx(mut block: u128, key: u128) -> u128 {
    // x
    block ^= key;
    // s
    block = apply_sbox(block, &P);
    // l
    l(block)
}

#[inline(always)]
fn lsx_inv(mut block: u128, key: u128) -> u128 {
    // x
    block ^= key;
    // l_inv
    block = l_inv(block);
    // s_inv
    apply_sbox(block, &P_INV)
}

pub(super) fn expand(key: &Key) -> RoundKeys {
    let ([k1, k2], []) = key.as_chunks() else {
        unreachable!();
    };

    let mut k1 = u128::from_le_bytes(*k1);
    let mut k2 = u128::from_le_bytes(*k2);

    let mut keys = RoundKeys::default();
    keys[0] = k1;
    keys[1] = k2;

    for i in 1..5 {
        for j in 0..4 {
            let idx = 8 * (i - 1) + 2 * j;
            k2 ^= lsx(k1, KEYGEN[idx]);
            k1 ^= lsx(k2, KEYGEN[idx + 1]);
        }
        keys[2 * i] = k1;
        keys[2 * i + 1] = k2;
    }
    keys
}

#[inline]
pub(super) fn encrypt_block(rk: &RoundKeys, mut block: InOut<'_, '_, Block>) {
    let mut b = u128::from_le_bytes(block.get_in().0);
    for i in 0..9 {
        b = lsx(b, rk[i]);
    }
    b ^= rk[9];
    block.get_out().0 = b.to_le_bytes();
}

#[inline]
pub(super) fn decrypt_block(rk: &RoundKeys, mut block: InOut<'_, '_, Block>) {
    let mut b = u128::from_le_bytes(block.get_in().0);
    for i in 0..9 {
        b = lsx_inv(b, rk[9 - i]);
    }
    b ^= rk[0];
    block.get_out().0 = b.to_le_bytes();
}
