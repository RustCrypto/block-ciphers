use crate::{
    Block, Key,
    backends::fused_tables::{DEC_TABLE, ENC_TABLE, Table},
    consts::{P, P_INV},
    utils::KEYGEN,
};
use cipher::{Array, InOut, consts::U4, typenum::Unsigned};

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

pub(super) type RoundKeys = [__m128i; 10];
pub(super) type ParBlocksSize = U4;

type ParBlocks = Array<Block, ParBlocksSize>;

#[rustfmt::skip]
macro_rules! unroll_par {
    ($var:ident, $body:block) => {{
        { let $var: usize = 0; $body; }
        { let $var: usize = 1; $body; }
        { let $var: usize = 2; $body; }
        { let $var: usize = 3; $body; }
    }};
}

#[target_feature(enable = "sse2")]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn extract_u16<const N: i32>(v: __m128i) -> u16 {
    _mm_extract_epi16::<N>(v) as u16
}

#[inline]
#[target_feature(enable = "sse2")]
#[allow(clippy::cast_possible_wrap)]
fn sub_bytes(block: __m128i, sbox: &[u8; 256]) -> __m128i {
    let t0 = extract_u16::<0>(block);
    let t1 = extract_u16::<1>(block);
    let t2 = extract_u16::<2>(block);
    let t3 = extract_u16::<3>(block);
    let t4 = extract_u16::<4>(block);
    let t5 = extract_u16::<5>(block);
    let t6 = extract_u16::<6>(block);
    let t7 = extract_u16::<7>(block);

    _mm_set_epi8(
        sbox[(t7 >> 8) as usize] as i8,
        sbox[(t7 & 0xFF) as usize] as i8,
        sbox[(t6 >> 8) as usize] as i8,
        sbox[(t6 & 0xFF) as usize] as i8,
        sbox[(t5 >> 8) as usize] as i8,
        sbox[(t5 & 0xFF) as usize] as i8,
        sbox[(t4 >> 8) as usize] as i8,
        sbox[(t4 & 0xFF) as usize] as i8,
        sbox[(t3 >> 8) as usize] as i8,
        sbox[(t3 & 0xFF) as usize] as i8,
        sbox[(t2 >> 8) as usize] as i8,
        sbox[(t2 & 0xFF) as usize] as i8,
        sbox[(t1 >> 8) as usize] as i8,
        sbox[(t1 & 0xFF) as usize] as i8,
        sbox[(t0 >> 8) as usize] as i8,
        sbox[(t0 & 0xFF) as usize] as i8,
    )
}

#[inline]
#[target_feature(enable = "sse2")]
fn transform(block: __m128i, table: &Table) -> __m128i {
    macro_rules! get {
        ($table:expr, $ind:expr, $i:expr) => {{
            let idx = usize::from(extract_u16::<$i>($ind));
            // SAFETY: correct alignment of `p` is guaranteed since offset values
            // are shifted by 4 bits left and the table is aligned to 16 bytes
            unsafe {
                let p: *const u8 = $table.as_ptr().cast::<u8>().add(idx);
                debug_assert_eq!(p as usize % 16, 0);
                _mm_load_si128(p.cast())
            }
        }};
    }

    macro_rules! xor_get {
        ($val:expr, $table:expr, $ind:expr, $i:expr) => {
            $val = _mm_xor_si128($val, get!($table, $ind, $i));
        };
    }

    let ind = _mm_set_epi64x(0x0f0e0d0c0b0a0908, 0x0706050403020100);

    let lind = _mm_slli_epi16(_mm_unpacklo_epi8(block, ind), 4);

    let mut lt = get!(table, lind, 0);
    xor_get!(lt, table, lind, 1);
    xor_get!(lt, table, lind, 2);
    xor_get!(lt, table, lind, 3);
    xor_get!(lt, table, lind, 4);
    xor_get!(lt, table, lind, 5);
    xor_get!(lt, table, lind, 6);
    xor_get!(lt, table, lind, 7);

    let rind = _mm_slli_epi16(_mm_unpackhi_epi8(block, ind), 4);

    let mut rt = get!(table, rind, 0);
    xor_get!(rt, table, rind, 1);
    xor_get!(rt, table, rind, 2);
    xor_get!(rt, table, rind, 3);
    xor_get!(rt, table, rind, 4);
    xor_get!(rt, table, rind, 5);
    xor_get!(rt, table, rind, 6);
    xor_get!(rt, table, rind, 7);

    _mm_xor_si128(lt, rt)
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn expand_enc_keys(key: &Key) -> RoundKeys {
    macro_rules! next_const {
        ($i:expr) => {
            // SAFETY: correct alignment of `p` is guaranteed since the table is aligned to 16 bytes
            unsafe {
                let p: *const __m128i = KEYGEN.as_ptr().cast();
                let p = p.add($i);
                debug_assert_eq!(p as usize % 16, 0);
                $i += 1;
                _mm_load_si128(p)
            }
        };
    }
    let mut enc_keys = [_mm_setzero_si128(); 10];

    let pk: *const __m128i = key.as_ptr().cast();
    // SAFETY: `_mm_loadu_si128` supports unaligned loads
    let (mut k1, mut k2) = unsafe { (_mm_loadu_si128(pk), _mm_loadu_si128(pk.add(1))) };
    enc_keys[0] = k1;
    enc_keys[1] = k2;

    let mut cidx = 0;
    for i in 1..5 {
        for _ in 0..4 {
            let mut t = _mm_xor_si128(k1, next_const!(cidx));
            t = transform(t, &ENC_TABLE);
            k2 = _mm_xor_si128(k2, t);

            let mut t = _mm_xor_si128(k2, next_const!(cidx));
            t = transform(t, &ENC_TABLE);
            k1 = _mm_xor_si128(k1, t);
        }

        enc_keys[2 * i] = k1;
        enc_keys[2 * i + 1] = k2;
    }

    enc_keys
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn inv_enc_keys(enc_keys: &RoundKeys) -> RoundKeys {
    let mut dec_keys = [_mm_setzero_si128(); 10];

    dec_keys[0] = enc_keys[9];
    for i in 1..9 {
        let k = sub_bytes(enc_keys[i], &P);
        dec_keys[9 - i] = transform(k, &DEC_TABLE);
    }
    dec_keys[9] = enc_keys[0];

    dec_keys
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn encrypt_block(rk: &RoundKeys, block: InOut<Block>) {
    let (in_ptr, out_ptr) = block.into_raw();
    // SAFETY: `_mm_loadu_si128` supports unaligned loads
    let mut b = unsafe { _mm_loadu_si128(in_ptr.cast()) };

    for i in 0..9 {
        b = _mm_xor_si128(b, rk[i]);
        b = transform(b, &ENC_TABLE);
    }
    b = _mm_xor_si128(b, rk[9]);
    // SAFETY: `_mm_loadu_si128` supports unaligned loads
    unsafe { _mm_storeu_si128(out_ptr.cast(), b) };
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn encrypt_par_blocks(rk: &RoundKeys, blocks: InOut<'_, '_, ParBlocks>) {
    let (in_ptr, out_ptr) = blocks.into_raw();
    let in_ptr: *const __m128i = in_ptr.cast();
    let out_ptr: *mut __m128i = out_ptr.cast();

    let mut blocks = [_mm_setzero_si128(); ParBlocksSize::USIZE];
    unroll_par!(i, {
        // SAFETY: `_mm_loadu_si128` supports unaligned loads
        blocks[i] = unsafe { _mm_loadu_si128(in_ptr.add(i)) };
    });

    for i in 0..9 {
        unroll_par!(j, {
            let t = _mm_xor_si128(blocks[j], rk[i]);
            blocks[j] = transform(t, &ENC_TABLE);
        });
    }

    unroll_par!(i, {
        let t = _mm_xor_si128(blocks[i], rk[9]);
        // SAFETY: `_mm_loadu_si128` supports unaligned loads
        unsafe { _mm_storeu_si128(out_ptr.add(i), t) };
    });
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn decrypt_block(rk: &RoundKeys, block: InOut<'_, '_, Block>) {
    let (in_ptr, out_ptr) = block.into_raw();
    // SAFETY: `_mm_loadu_si128` supports unaligned loads
    let mut b = unsafe { _mm_loadu_si128(in_ptr.cast()) };

    b = _mm_xor_si128(b, rk[0]);

    b = sub_bytes(b, &P);
    b = transform(b, &DEC_TABLE);

    for i in 1..9 {
        b = transform(b, &DEC_TABLE);
        b = _mm_xor_si128(b, rk[i]);
    }
    b = sub_bytes(b, &P_INV);
    b = _mm_xor_si128(b, rk[9]);

    // SAFETY: `_mm_loadu_si128` supports unaligned loads
    unsafe { _mm_storeu_si128(out_ptr.cast(), b) };
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn decrypt_par_blocks(rk: &RoundKeys, blocks: InOut<'_, '_, ParBlocks>) {
    let (in_ptr, out_ptr) = blocks.into_raw();
    let in_ptr: *const __m128i = in_ptr.cast();
    let out_ptr: *mut __m128i = out_ptr.cast();

    let mut blocks = [_mm_setzero_si128(); ParBlocksSize::USIZE];
    unroll_par!(i, {
        // SAFETY: `_mm_loadu_si128` supports unaligned loads
        blocks[i] = unsafe { _mm_loadu_si128(in_ptr.add(i)) };
    });

    unroll_par!(i, {
        let t = _mm_xor_si128(blocks[i], rk[0]);
        let t = sub_bytes(t, &P);
        blocks[i] = transform(t, &DEC_TABLE);
    });

    for i in 1..9 {
        unroll_par!(j, {
            let t = transform(blocks[j], &DEC_TABLE);
            blocks[j] = _mm_xor_si128(t, rk[i]);
        });
    }

    unroll_par!(i, {
        let t = sub_bytes(blocks[i], &P_INV);
        let t2 = _mm_xor_si128(t, rk[9]);
        // SAFETY: `_mm_loadu_si128` supports unaligned loads
        unsafe { _mm_storeu_si128(out_ptr.add(i), t2) };
    });
}
