//! Kalyna key expansion.
//!
//! Implements the key schedule from the Kalyna specification: the
//! intermediate key `kt` is computed first, the even-indexed round keys
//! are derived from it, and the odd-indexed round keys are obtained by a
//! fixed byte rotation of the preceding even key.
//!
//! The public type aliases cover Kalyna-128 (16-byte key, 11 round keys),
//! Kalyna-256 (32-byte key, 15 round keys) and Kalyna-512
//! (64-byte key, 19 round keys).

// ([0-9a-fA-F]{2}) & 0x$1,

use cipher::{
    Block, BlockSizeUser,
    array::{Array, ArraySize},
    block,
    consts::{U11, U15, U16, U19, U32, U64},
    inout::InOut,
};

use crate::encdec::{mix_columns, shift_rows, sub_bytes};

/// Key block for Kalyna-128 (16 bytes).
pub(crate) type Kalyna128KeyBlock = Array<u8, U16>;
/// Key block for Kalyna-256 (32 bytes).
pub(crate) type Kalyna256KeyBlock = Array<u8, U32>;
/// Key block for Kalyna-512 (64 bytes).
pub(crate) type Kalyna512KeyBlock = Array<u8, U64>;

/// The 11 round keys of Kalyna-128.
pub(crate) type Kalyna128_128RoundKeys = Array<Kalyna128KeyBlock, U11>;

pub(crate) type Kalyna128_256RoundKeys = Array<Kalyna128KeyBlock, U15>;
/// The 15 round keys of Kalyna-256.
pub(crate) type Kalyna256_256RoundKeys = Array<Kalyna256KeyBlock, U15>;

pub(crate) type Kalyna256_512RoundKeys = Array<Kalyna256KeyBlock, U19>;
/// The 19 round keys of Kalyna-512.
pub(crate) type Kalyna512_512RoundKeys = Array<Kalyna512KeyBlock, U19>;

/// Expands a key of size `K` into `L` round keys of size `J`.
///
/// Entry point of the key schedule: computes the intermediate key, then
/// the even-indexed round keys, then the odd-indexed ones.
pub(crate) fn expand_key<K: BlockSizeUser, L: ArraySize, J: BlockSizeUser>(
    key: &Block<K>,
    expanded_keys: &mut Array<Block<J>, L>,
) {
    let mut intermediate_key = Block::<J>::default();
    expand_intermediate_key::<K, L, J>(key, expanded_keys, &mut intermediate_key);
    expand_even_round_keys::<K, L, J>(key, expanded_keys, &intermediate_key);
    expand_odd_round_keys::<L, J>(expanded_keys);
}

/// Computes the intermediate key `kt` (first step of the Kalyna key
/// schedule) from the key and the round key array.
pub(crate) fn expand_intermediate_key<K: BlockSizeUser, L: ArraySize, J: BlockSizeUser>(
    key: &Block<K>,
    expanded_keys: &Array<Block<J>, L>,
    mut intermediate_key: &mut Block<J>,
) {
    let k_len = key.len();

    let mut k_alpha: Block<J> = Array::default();
    k_alpha.copy_from_slice(&key[0..intermediate_key.len()]);
    let mut k_omega: Block<J> = Array::default();
    k_omega.copy_from_slice(&key[k_len - intermediate_key.len()..k_len]);

    intermediate_key[0] = key.len() as u8 / 8 + intermediate_key.len() as u8 / 8 + 1;

    add_round_key_expand::<J>(&k_alpha, &mut intermediate_key);

    sub_bytes::<J>(&mut intermediate_key);
    shift_rows::<J>(&mut intermediate_key);
    mix_columns::<J>(&mut intermediate_key);

    xor_round_key_expand::<J>(&k_omega, &mut intermediate_key);

    sub_bytes::<J>(&mut intermediate_key);
    shift_rows::<J>(&mut intermediate_key);
    mix_columns::<J>(&mut intermediate_key);

    add_round_key_expand::<J>(&k_alpha, &mut intermediate_key);

    sub_bytes::<J>(&mut intermediate_key);
    shift_rows::<J>(&mut intermediate_key);
    mix_columns::<J>(&mut intermediate_key);
}

/// Computes the even-indexed round keys by transforming the key with
/// `kt + tmv` for the incrementing `tmv` value.
pub(crate) fn expand_even_round_keys<K: BlockSizeUser, L: ArraySize, J: BlockSizeUser>(
    key: &Block<K>,
    expanded_keys: &mut Array<Block<J>, L>,
    intermediate_key: &Block<J>,
) {
    let mut tmv = Block::<J>::default();
    for word in tmv.chunks_exact_mut(8) {
        word.copy_from_slice(&0x0001_0001_0001_0001u64.to_le_bytes());
    }

    let mut k = key.clone();
    let diff_size = key.len() != intermediate_key.len();

    for i in (0..expanded_keys.len()).step_by(2) {
        let mut kt_round = intermediate_key.clone();
        add_round_key_expand::<J>(&tmv, &mut kt_round);

        expanded_keys[i] = apply_even_round_transform::<K, J>(&k, &kt_round);

        if diff_size {
            let mid = k.len() / 2;
            if i % 4 == 0 {
                k.rotate_right(mid);
            } else {
                k.rotate_right(mid - 8);
            }
        } else {
            k.rotate_left(8); // spec has error (╯°□°)╯︵ ┻━┻
        }

        shift_left_words::<J>(&mut tmv);
    }
}

pub(crate) fn apply_even_round_transform<K: BlockSizeUser, J: BlockSizeUser>(
    key: &Block<K>,
    kt_round: &Block<J>,
) -> Block<J> {
    let round_key_len = kt_round.len();

    let mut state = Block::<J>::default();
    state.copy_from_slice(&key.as_slice()[0..round_key_len]);

    add_round_key_expand::<J>(&kt_round, &mut state);

    sub_bytes::<J>(&mut state);
    shift_rows::<J>(&mut state);
    mix_columns::<J>(&mut state);

    xor_round_key_expand::<J>(&kt_round, &mut state);

    sub_bytes::<J>(&mut state);
    shift_rows::<J>(&mut state);
    mix_columns::<J>(&mut state);

    add_round_key_expand::<J>(&kt_round, &mut state);

    state
}

pub(crate) fn shift_left_words<B: BlockSizeUser>(block: &mut Block<B>) {
    for word in block.chunks_exact_mut(8) {
        let w = u64::from_le_bytes(word.try_into().unwrap());
        word.copy_from_slice(&(w << 1).to_le_bytes());
    }
}

/// Computes the odd-indexed round keys by rotating the preceding
/// even-indexed key left by `round_key_len (in bits) / 4 + 24` bits or round_key_len (in bytes) / 4 + 3.
pub(crate) fn expand_odd_round_keys<L: ArraySize, J: BlockSizeUser>(
    mut expanded_keys: &mut Array<Block<J>, L>,
) {
    let round_key_len = expanded_keys[0].len();
    let nb_round = expanded_keys.len();
    for i in (1..nb_round).step_by(2) {
        expanded_keys[i] = expanded_keys[i - 1].clone();
        expanded_keys[i].rotate_left(round_key_len / 4 + 3);
    }
}

/// Adds `key` (byte slice) to `block` per 8-byte word modulo 2^64.
pub(crate) fn add_round_key_expand<B: BlockSizeUser>(key: &[u8], block: &mut Block<B>) {
    assert_eq!(key.len(), block.len());

    for (bw, kw) in block.chunks_exact_mut(8).zip(key.chunks_exact(8)) {
        let w = u64::from_le_bytes(bw.try_into().unwrap());
        let k = u64::from_le_bytes(kw.try_into().unwrap());
        bw.copy_from_slice(&w.wrapping_add(k).to_le_bytes());
    }
}

/// XORs `key` (byte slice) into `block` byte-wise.
pub(crate) fn xor_round_key_expand<B: BlockSizeUser>(key: &[u8], block: &mut Block<B>) {
    let len = key.len();
    assert!(len == block.len());
    for i in 0..len {
        block[i] = block[i] ^ key[i]
    }
}
