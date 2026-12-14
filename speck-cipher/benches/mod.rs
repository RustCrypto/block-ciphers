#![feature(test)]
#![allow(missing_docs)]
extern crate test;

use cipher::{block_decryptor_bench, block_encryptor_bench};

block_encryptor_bench!(
    Key: speck_cipher::Speck32_64,
    speck_32_64_encrypt_block,
    speck_32_64_encrypt_blocks,
);
block_decryptor_bench!(
    Key: speck_cipher::Speck32_64,
    speck_32_64_decrypt_block,
    speck_32_64_decrypt_blocks,
);

block_encryptor_bench!(
    Key: speck_cipher::Speck128_256,
    speck_128_256_encrypt_block,
    speck_128_256_encrypt_blocks,
);
block_decryptor_bench!(
    Key: speck_cipher::Speck128_256,
    speck_128_256_decrypt_block,
    speck_128_256_decrypt_blocks,
);
