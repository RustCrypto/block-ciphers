use super::super::fused_tables::{DEC_TABLE, ENC_TABLE, Table};
use crate::{
    Block, Key,
    consts::{P, P_INV},
    utils::KEYGEN,
};
use cipher::{Array, InOut, consts, typenum::Unsigned};

use core::arch::aarch64::*;

pub(super) type RoundKeys = [uint8x16_t; 10];

pub(super) type ParBlocksSize = consts::U8;
type ParBlocks = Array<Block, ParBlocksSize>;

#[rustfmt::skip]
macro_rules! unroll_par {
    ($var:ident, $body:block) => {
        { let $var: usize = 0; $body; }
        { let $var: usize = 1; $body; }
        { let $var: usize = 2; $body; }
        { let $var: usize = 3; $body; }
        { let $var: usize = 4; $body; }
        { let $var: usize = 5; $body; }
        { let $var: usize = 6; $body; }
        { let $var: usize = 7; $body; }
    };
}

#[inline]
#[target_feature(enable = "neon")]
fn sub_bytes(block: uint8x16_t, sbox: &[u8; 256]) -> uint8x16_t {
    let value_vector = vdupq_n_u8(64);

    // Split the sbox table into four parts
    // SAFETY: any bit pattern is valid for both types, their size is equal,
    // and `transmute_copy` supports unaligned reads
    let sbox: [uint8x16x4_t; 4] = unsafe { core::mem::transmute_copy(sbox) };

    // Indexing each part of the sbox table
    let result1 = vqtbl4q_u8(sbox[0], block);
    let block_1 = vsubq_u8(block, value_vector);
    let result2 = vqtbl4q_u8(sbox[1], block_1);
    let block_2 = vsubq_u8(block_1, value_vector);
    let result3 = vqtbl4q_u8(sbox[2], block_2);
    let block_3 = vsubq_u8(block_2, value_vector);
    let result4 = vqtbl4q_u8(sbox[3], block_3);
    // Merging results
    vorrq_u8(vorrq_u8(result1, result2), vorrq_u8(result3, result4))
}

#[inline]
#[target_feature(enable = "neon")]
fn transform(block: uint8x16_t, table: &Table) -> uint8x16_t {
    macro_rules! get {
        ($table:expr, $ind:expr, $i:expr) => {
            // SAFETY: we read data from the table as `uint8x16_t`
            unsafe {
                let idx = vgetq_lane_u16($ind, $i) as usize;
                let p = $table.as_ptr().cast::<u8>().add(idx);
                vld1q_u8(p)
            }
        };
    }

    macro_rules! xor_get {
        ($val:expr, $table:expr, $ind:expr, $i:expr) => {
            $val = veorq_u8($val, get!($table, $ind, $i));
        };
    }

    let ind = vcombine_u8(
        vcreate_u8(0x0706050403020100),
        vcreate_u8(0x0f0e0d0c0b0a0908),
    );
    let test = vzip1q_u8(block, ind);

    let lind = vshlq_n_u16(vreinterpretq_u16_u8(test), 4);

    let mut lt = get!(table, lind, 0);

    xor_get!(lt, table, lind, 1);
    xor_get!(lt, table, lind, 2);
    xor_get!(lt, table, lind, 3);
    xor_get!(lt, table, lind, 4);
    xor_get!(lt, table, lind, 5);
    xor_get!(lt, table, lind, 6);
    xor_get!(lt, table, lind, 7);

    let rind = vshlq_n_u16(vreinterpretq_u16_u8(vzip2q_u8(block, ind)), 4);

    let mut rt = get!(table, rind, 0);
    xor_get!(rt, table, rind, 1);
    xor_get!(rt, table, rind, 2);
    xor_get!(rt, table, rind, 3);
    xor_get!(rt, table, rind, 4);
    xor_get!(rt, table, rind, 5);
    xor_get!(rt, table, rind, 6);
    xor_get!(rt, table, rind, 7);

    veorq_u8(lt, rt)
}

#[target_feature(enable = "neon")]
pub(super) fn expand_enc_keys(key: &Key) -> RoundKeys {
    macro_rules! next_const {
        ($i:expr) => {
            // SAFETY: we read data from the table as `uint8x16_t`
            unsafe {
                let p: *const u128 = KEYGEN.as_ptr();
                let p = p.add($i);
                $i += 1;
                vld1q_u8(p.cast())
            }
        };
    }

    let mut enc_keys = [vdupq_n_u8(0); 10];

    // SAFETY: read the key as two `uint8x16_t`
    let (mut k1, mut k2) = unsafe { (vld1q_u8(key.as_ptr()), vld1q_u8(key.as_ptr().add(16))) };
    enc_keys[0] = k1;
    enc_keys[1] = k2;

    let mut cidx = 0;
    for i in 1..5 {
        for _ in 0..4 {
            let mut t = veorq_u8(k1, next_const!(cidx));
            t = transform(t, &ENC_TABLE);
            k2 = veorq_u8(k2, t);

            let mut t = veorq_u8(k2, next_const!(cidx));
            t = transform(t, &ENC_TABLE);
            k1 = veorq_u8(k1, t);
        }

        enc_keys[2 * i] = k1;
        enc_keys[2 * i + 1] = k2;
    }

    enc_keys
}

#[inline]
#[target_feature(enable = "neon")]
pub(super) fn inv_enc_keys(enc_keys: &RoundKeys) -> RoundKeys {
    let mut dec_keys = [vdupq_n_u8(0); 10];

    dec_keys[0] = enc_keys[9];
    for i in 1..9 {
        let k = sub_bytes(enc_keys[i], &P);
        dec_keys[9 - i] = transform(k, &DEC_TABLE);
    }
    dec_keys[9] = enc_keys[0];

    dec_keys
}

#[inline]
#[target_feature(enable = "neon")]
pub(super) fn encrypt_block(rk: &RoundKeys, block: InOut<'_, '_, Block>) {
    let (in_ptr, out_ptr) = block.into_raw();
    // SAFETY: `vld1q_u8` supports unalinged read
    let mut b = unsafe { vld1q_u8(in_ptr.cast()) };

    for i in 0..9 {
        b = veorq_u8(b, rk[i]);
        b = transform(b, &ENC_TABLE);
    }
    b = veorq_u8(b, rk[9]);
    // SAFETY: `vst1q_u8` supports unalinged writes
    unsafe { vst1q_u8(out_ptr.cast(), b) };
}

#[inline]
#[target_feature(enable = "neon")]
pub(super) fn encrypt_par_blocks(rk: &RoundKeys, blocks: InOut<'_, '_, ParBlocks>) {
    let (in_ptr, out_ptr) = blocks.into_raw();
    let in_ptr: *const Block = in_ptr.cast();
    let out_ptr: *mut Block = out_ptr.cast();

    let mut blocks = [vdupq_n_u8(0); ParBlocksSize::USIZE];
    unroll_par! {
        i, {
            // SAFETY: `vld1q_u8` supports unalinged read
            blocks[i] = unsafe { vld1q_u8(in_ptr.add(i).cast()) };
        }
    };

    for i in 0..9 {
        unroll_par!(j, {
            let t = veorq_u8(blocks[j], rk[i]);
            blocks[j] = transform(t, &ENC_TABLE);
        });
    }

    unroll_par! {
        i, {
            let t = veorq_u8(blocks[i], rk[9]);
            // SAFETY: `vst1q_u8` supports unalinged writes
            unsafe { vst1q_u8(out_ptr.add(i).cast(), t) };
        }
    };
}

#[inline]
#[target_feature(enable = "neon")]
pub(super) fn decrypt_block(rk: &RoundKeys, block: InOut<'_, '_, Block>) {
    let (in_ptr, out_ptr) = block.into_raw();
    // SAFETY: `vld1q_u8` supports unalinged read
    let mut b = unsafe { vld1q_u8(in_ptr.cast()) };

    b = veorq_u8(b, rk[0]);

    b = sub_bytes(b, &P);
    b = transform(b, &DEC_TABLE);

    for i in 1..9 {
        b = transform(b, &DEC_TABLE);
        b = veorq_u8(b, rk[i]);
    }
    b = sub_bytes(b, &P_INV);
    b = veorq_u8(b, rk[9]);

    // SAFETY: `vst1q_u8` supports unalinged writes
    unsafe { vst1q_u8(out_ptr.cast(), b) };
}

#[inline]
#[target_feature(enable = "neon")]
pub(super) fn decrypt_par_blocks(rk: &RoundKeys, blocks: InOut<'_, '_, ParBlocks>) {
    let (in_ptr, out_ptr) = blocks.into_raw();
    let in_ptr: *const Block = in_ptr.cast();
    let out_ptr: *mut Block = out_ptr.cast();

    let mut blocks = [vdupq_n_u8(0); ParBlocksSize::USIZE];
    unroll_par! {
        i, {
            // SAFETY: `vld1q_u8` supports unalinged read
            blocks[i] = unsafe { vld1q_u8(in_ptr.add(i).cast()) };
        }
    };

    unroll_par! {
        i, {
            let t = veorq_u8(blocks[i],rk[0]);
            let t = sub_bytes(t, &P);
            blocks[i] = transform(t, &DEC_TABLE);
        }
    }

    for i in 1..9 {
        unroll_par! {
            j, {
                let t = transform(blocks[j], &DEC_TABLE);
                blocks[j] = veorq_u8(t, rk[i]);
            }
        }
    }

    unroll_par! {
        i, {
            let t = sub_bytes(blocks[i], &P_INV);
            let t2 = veorq_u8(t, rk[9]);
            // SAFETY: `vst1q_u8` supports unalinged writes
            unsafe { vst1q_u8(out_ptr.add(i).cast(), t2) };
        }
    }
}
