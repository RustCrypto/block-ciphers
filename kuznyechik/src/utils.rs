use crate::gft::{GFT_16, GFT_32, GFT_133, GFT_148, GFT_192, GFT_194, GFT_251};

#[allow(clippy::cast_possible_truncation)]
pub(crate) const fn l_step(msg: u128, i: usize) -> u128 {
    let r = (8 * i) as u32;
    let mut t = msg.rotate_left(r).to_le_bytes();
    // The linear transform coefficients are palindromic, so by linearity
    // of multiplication in GF(2^8) symmetric pairs can be XORed before
    // the table lookup: `c * a ^ c * b == c * (a ^ b)`.
    let mut x = t[15];
    x ^= GFT_148[(t[14] ^ t[0]) as usize];
    x ^= GFT_32[(t[13] ^ t[1]) as usize];
    x ^= GFT_133[(t[12] ^ t[2]) as usize];
    x ^= GFT_16[(t[11] ^ t[3]) as usize];
    x ^= GFT_194[(t[10] ^ t[4]) as usize];
    x ^= GFT_192[(t[9] ^ t[5]) as usize];
    x ^= t[8] ^ t[6];
    x ^= GFT_251[t[7] as usize];

    t[15] = x;
    u128::from_le_bytes(t).rotate_right(r)
}

/// Constants used to generate round keys
pub(crate) static KEYGEN: [u128; 32] = {
    let mut res = [0u128; 32];
    let mut n = 0;
    while n < res.len() {
        let mut block: u128 = ((n + 1) as u128) << 120;

        let mut i = 0;
        while i < 16 {
            block = l_step(block, i);
            i += 1;
        }
        res[n] = block;
        n += 1;
    }
    res
};
