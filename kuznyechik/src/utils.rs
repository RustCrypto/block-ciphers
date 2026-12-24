use crate::gft::{GFT_16, GFT_32, GFT_133, GFT_148, GFT_192, GFT_194, GFT_251};

const fn r(msg: u128) -> u128 {
    let t = msg.to_le_bytes();
    // The linear transform coefficients are palindromic, so by linearity
    // of multiplication in GF(2^8) symmetric pairs can be XORed before
    // the table lookup: `c * a ^ c * b == c * (a ^ b)`.
    let x = GFT_148[(t[14] ^ t[0]) as usize]
        ^ GFT_32[(t[13] ^ t[1]) as usize]
        ^ GFT_133[(t[12] ^ t[2]) as usize]
        ^ GFT_16[(t[11] ^ t[3]) as usize]
        ^ GFT_194[(t[10] ^ t[4]) as usize]
        ^ GFT_192[(t[9] ^ t[5]) as usize]
        ^ (t[8] ^ t[6])
        ^ GFT_251[t[7] as usize];

    msg.rotate_left(8) ^ (x as u128)
}

const fn r_inv(msg: u128) -> u128 {
    let t = msg.to_le_bytes();
    // The linear transform coefficients are palindromic, so by linearity
    // of multiplication in GF(2^8) symmetric pairs can be XORed before
    // the table lookup: `c * a ^ c * b == c * (a ^ b)`.
    let x = GFT_148[(t[15] ^ t[1]) as usize]
        ^ GFT_32[(t[14] ^ t[2]) as usize]
        ^ GFT_133[(t[13] ^ t[3]) as usize]
        ^ GFT_16[(t[12] ^ t[4]) as usize]
        ^ GFT_194[(t[11] ^ t[5]) as usize]
        ^ GFT_192[(t[10] ^ t[6]) as usize]
        ^ (t[9] ^ t[7])
        ^ GFT_251[t[8] as usize];

    (msg ^ (x as u128)).rotate_right(8)
}

pub(crate) const fn l(mut block: u128) -> u128 {
    let mut i = 0;
    while i < 16 {
        block = r(block);
        i += 1;
    }
    block
}

pub(crate) const fn l_inv(mut block: u128) -> u128 {
    let mut i = 0;
    while i < 16 {
        block = r_inv(block);
        i += 1;
    }
    block
}

/// Constants used to generate round keys
pub(crate) static KEYGEN: [u128; 32] = {
    let mut res = [0u128; 32];
    let mut n = 0;
    while n < res.len() {
        let block: u128 = ((n + 1) as u128) << 120;
        res[n] = l(block);
        n += 1;
    }
    res
};
