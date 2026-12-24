//! Generated using the code in:
//! <https://www.ietf.org/archive/id/draft-krovetz-rc6-rc5-vectors-00.txt>
use cipher::consts::*;
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit, array::Array};
use hex_literal::hex;
use rc6::RC6;

#[test]
fn enc_dec_8_12_4() {
    let key = hex!("00010203");
    let pt = hex!("00010203");
    let ct = hex!("AEFC4612");

    let rc6 = <RC6<u8, U12, U4> as KeyInit>::new_from_slice(&key).expect("supported key size");

    let mut block = Array(pt);
    rc6.encrypt_block(&mut block);

    assert_eq!(ct, block[..]);

    rc6.decrypt_block(&mut block);
    assert_eq!(pt, block[..]);
}

#[test]
fn enc_dec_16_16_8() {
    let key = hex!("0001020304050607");
    let pt = hex!("0001020304050607");
    let ct = hex!("2FF0B68EAEFFAD5B");

    let rc6 = <RC6<u16, U16, U8> as KeyInit>::new_from_slice(&key).expect("supported key size");
    let mut block = Array(pt);
    rc6.encrypt_block(&mut block);

    assert_eq!(ct, block[..]);

    rc6.decrypt_block(&mut block);
    assert_eq!(pt, block[..]);
}

#[test]
fn enc_dec_32_20_16() {
    let key = hex!("000102030405060708090A0B0C0D0E0F");
    let pt = hex!("000102030405060708090A0B0C0D0E0F");
    let ct = hex!("3A96F9C7F6755CFE46F00E3DCD5D2A3C");

    let rc6 = <RC6<u32, U20, U16> as KeyInit>::new_from_slice(&key).expect("supported key size");
    let mut block = Array(pt);
    rc6.encrypt_block(&mut block);

    assert_eq!(ct, block[..]);

    rc6.decrypt_block(&mut block);
    assert_eq!(pt, block[..]);
}

#[test]
fn enc_dec_64_24_24() {
    let key = hex!(
        "000102030405060708090A0B0C0D0E0F"
        "1011121314151617"
    );

    let pt = hex!(
        "000102030405060708090A0B0C0D0E0F"
        "101112131415161718191A1B1C1D1E1F");
    let ct = hex!(
        "C002DE050BD55E5D36864AB9853338E6"
        "DC4A1326C6BDAAEB1BC9E4FD67886617"
    );

    let rc6 = <RC6<u64, U24, U24> as KeyInit>::new_from_slice(&key).expect("supported key size");
    let mut block = Array(pt);
    rc6.encrypt_block(&mut block);

    assert_eq!(ct, block[..]);

    rc6.decrypt_block(&mut block);
    assert_eq!(pt, block[..]);
}
