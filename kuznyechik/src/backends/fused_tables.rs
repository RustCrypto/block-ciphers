use crate::{consts, utils::l_step};

pub(crate) type Table = [[u128; 256]; 16];

pub(crate) static ENC_TABLE: Table = {
    let mut table = [[0u128; 256]; 16];
    let mut i = 0;
    while i < 16 {
        let mut j = 0;
        while j < 256 {
            let mut block = (consts::P[j] as u128) << (8 * i);
            let mut n = 0;
            while n < 16 {
                block = l_step(block, n);
                n += 1;
            }
            table[i][j] = block;
            j += 1;
        }
        i += 1;
    }
    table
};

pub(crate) static DEC_TABLE: Table = {
    let mut table = [[0u128; 256]; 16];
    let mut i = 0;
    while i < 16 {
        let mut j = 0;
        while j < 256 {
            let mut block = (consts::P_INV[j] as u128) << (8 * i);
            let mut n = 0;
            while n < 16 {
                block = l_step(block, 15 - n);
                n += 1;
            }
            table[i][j] = block;
            j += 1;
        }
        i += 1;
    }
    table
};
