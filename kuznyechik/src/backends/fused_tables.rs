use crate::{
    consts,
    utils::{l, l_inv},
};

pub(crate) type Table = [[u128; 256]; 16];

pub(crate) static ENC_TABLE: Table = {
    let mut table = [[0u128; 256]; 16];
    let mut i = 0;
    while i < 16 {
        let mut j = 0;
        while j < 256 {
            let block = (consts::P[j] as u128) << (8 * i);
            table[i][j] = l(block);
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
            let block = (consts::P_INV[j] as u128) << (8 * i);
            table[i][j] = l_inv(block);
            j += 1;
        }
        i += 1;
    }
    table
};
