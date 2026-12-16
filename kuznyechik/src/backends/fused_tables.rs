use crate::{consts, utils::l_step};

pub(crate) type Table = [[u128; 256]; 16];

#[allow(long_running_const_eval)]
pub(crate) static ENC_TABLE: Table = {
    let mut table = [[0u128; 256]; 16];
    let mut i = 0;
    while i < 16 {
        let mut j = 0;
        while j < 256 {
            let mut block = [0u8; 16];
            block[i] = consts::P[j];

            let mut n = 0;
            while n < 16 {
                block = l_step(block, n);
                n += 1;
            }
            table[i][j] = u128::from_le_bytes(block);

            j += 1;
        }
        i += 1;
    }
    table
};

#[allow(long_running_const_eval)]
pub(crate) static DEC_TABLE: Table = {
    let mut table = [[0u128; 256]; 16];
    let mut i = 0;
    while i < 16 {
        let mut j = 0;
        while j < 256 {
            let mut block = [0u8; 16];
            block[i] = consts::P_INV[j];

            let mut n = 0;
            while n < 16 {
                block = l_step(block, 15 - n);
                n += 1;
            }
            table[i][j] = u128::from_le_bytes(block);

            j += 1;
        }
        i += 1;
    }
    table
};
