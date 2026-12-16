use super::super::fused_tables::{DEC_TABLE, ENC_TABLE, Table};
use crate::{
    Block, Key,
    consts::{P, P_INV},
    utils::KEYGEN,
};
use cipher::{Array, InOut, consts};

pub(super) type RoundKeys = [u128; 10];
pub(super) type ParBlocksSize = consts::U2;
type ParBlocks = Array<Block, ParBlocksSize>;

#[rustfmt::skip]
macro_rules! unroll_par {
    ($var:ident, $body:block) => {
        { let $var: usize = 0; $body; }
        { let $var: usize = 1; $body; }
    };
}

#[inline(always)]
fn sub_bytes(block: u128, sbox: &[u8; 256]) -> u128 {
    u128::from_le_bytes(block.to_le_bytes().map(|v| sbox[v as usize]))
}

#[inline(always)]
fn transform(block: u128, table: &Table) -> u128 {
    let block = block.to_le_bytes();
    let mut res = 0u128;
    for i in 0..16 {
        res ^= table[i][block[i] as usize];
    }
    #[cfg(target_endian = "big")]
    let res = res.swap_bytes();
    res
}

pub(super) fn expand_enc_keys(key: &Key) -> RoundKeys {
    #[inline(always)]
    fn next_const(i: usize) -> u128 {
        u128::from_le_bytes(KEYGEN[i].0)
    }

    let mut enc_keys = [0; 10];

    let (key_chunks, tail) = key.as_chunks();
    assert!(tail.is_empty());

    let mut k1 = u128::from_le_bytes(key_chunks[0]);
    let mut k2 = u128::from_le_bytes(key_chunks[1]);

    enc_keys[0] = k1;
    enc_keys[1] = k2;

    let mut cidx = 0;
    for i in 1..5 {
        for _ in 0..4 {
            let mut t = k1 ^ next_const(cidx);
            cidx += 1;
            t = transform(t, &ENC_TABLE);
            k2 ^= t;

            let mut t = k2 ^ next_const(cidx);
            cidx += 1;
            t = transform(t, &ENC_TABLE);
            k1 ^= t;
        }

        enc_keys[2 * i] = k1;
        enc_keys[2 * i + 1] = k2;
    }

    enc_keys
}

pub(super) fn inv_enc_keys(enc_keys: &RoundKeys) -> RoundKeys {
    let mut dec_keys = [0; 10];

    dec_keys[0] = enc_keys[9];
    for i in 1..9 {
        let k = sub_bytes(enc_keys[i], &P);
        dec_keys[9 - i] = transform(k, &DEC_TABLE);
    }
    dec_keys[9] = enc_keys[0];

    dec_keys
}

#[inline]
pub(super) fn encrypt_block(rk: &RoundKeys, mut block: InOut<'_, '_, Block>) {
    let mut b: u128 = u128::from_le_bytes(block.get_in().0);

    for i in 0..9 {
        b ^= rk[i];
        b = transform(b, &ENC_TABLE);
    }
    b ^= rk[9];

    block.get_out().0 = b.to_le_bytes();
}

#[inline]
pub(super) fn encrypt_par_blocks(rk: &RoundKeys, mut blocks: InOut<'_, '_, ParBlocks>) {
    let mut bs = blocks.get_in().0.map(|b| u128::from_le_bytes(b.0));

    for i in 0..9 {
        unroll_par!(j, {
            bs[j] ^= rk[i];
            bs[j] = transform(bs[j], &ENC_TABLE);
        });
    }

    unroll_par!(i, {
        bs[i] ^= rk[9];
        blocks.get_out()[i].0 = u128::to_le_bytes(bs[i]);
    });
}

#[inline]
pub(super) fn decrypt_block(rk: &RoundKeys, mut block: InOut<'_, '_, Block>) {
    let mut b: u128 = u128::from_le_bytes(block.get_in().0);

    b ^= rk[0];
    b = sub_bytes(b, &P);
    b = transform(b, &DEC_TABLE);

    for i in 1..9 {
        b = transform(b, &DEC_TABLE);
        b ^= rk[i];
    }
    b = sub_bytes(b, &P_INV);
    b ^= rk[9];

    block.get_out().0 = b.to_le_bytes();
}

#[inline]
pub(super) fn decrypt_par_blocks(rk: &RoundKeys, mut blocks: InOut<'_, '_, ParBlocks>) {
    let mut bs = blocks.get_in().0.map(|b| u128::from_le_bytes(b.0));

    unroll_par!(i, {
        bs[i] ^= rk[0];
        bs[i] = sub_bytes(bs[i], &P);
        bs[i] = transform(bs[i], &DEC_TABLE);
    });

    for i in 1..9 {
        unroll_par!(j, {
            bs[j] = transform(bs[j], &DEC_TABLE);
            bs[j] ^= rk[i];
        });
    }

    unroll_par!(i, {
        let mut b = sub_bytes(bs[i], &P_INV);
        b ^= rk[9];

        blocks.get_out()[i].0 = b.to_le_bytes();
    });
}
