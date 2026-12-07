//! Pure Rust implementation of the [Kalyna] block cipher.
//!
//! [Kalyna]: https://eprint.iacr.org/2015/650.pdf

#![no_std]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg"
)]
#![deny(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs, rust_2018_idioms)]

pub use cipher;
mod consts;
pub mod encdec;
pub mod expand;
#[cfg(test)]
mod tests;

use cipher::{
    AlgorithmName, BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt,
    BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, Key, KeyInit,
    KeySizeUser, ParBlocksSizeUser,
    consts::{U1, U11, U15, U16, U19, U32, U64},
};

use core::fmt;

use crate::expand::*;

macro_rules! impl_backends {
    (
        enc_name = $enc_name:ident,
        dec_name = $dec_name:ident,
        key_size = $key_size:ty,
        keys_ty = $keys_ty:ty,
        par_size = $par_size:ty,
        block_size = $block_size:ty,
        expand_keys = $expand_keys:expr,
        inv_keys = $inv_keys:expr,
        encrypt = $encrypt:expr,
        // encrypt_par = $encrypt_par:expr,
        decrypt = $decrypt:expr,
        // decrypt_par = $decrypt_par:expr,
) => {
        #[derive(Clone)]
        pub(crate) struct $enc_name {
            keys: $keys_ty,
        }

        impl cipher::BlockSizeUser for $enc_name {
            type BlockSize = $block_size;
        }

        impl cipher::ParBlocksSizeUser for $enc_name {
            type ParBlocksSize = $par_size;
        }

        impl cipher::KeySizeUser for $enc_name {
            type KeySize = $key_size;
        }

        impl cipher::KeyInit for $enc_name {
            #[inline]
            fn new(key: &cipher::Key<Self>) -> Self {
                let mut keys: $keys_ty = <$keys_ty>::default();
                $expand_keys(key.as_ref(), &mut keys);
                Self { keys }
            }
        }

        impl cipher::BlockCipherEncBackend for $enc_name {
            #[inline(always)]
            fn encrypt_block(&self, block: cipher::inout::InOut<'_, '_, cipher::Block<Self>>) {
                $encrypt(&self.keys, block)
            }

            /*
            #[inline(always)]
            fn encrypt_par_blocks(
                &self,
                blocks: cipher::inout::InOut<'_, '_, cipher::ParBlocks<Self>>,
            ) {
                $encrypt_par(&self.keys, blocks)
            }
            */
        }

        impl From<$enc_name> for $dec_name {
            #[inline]
            fn from(enc: $enc_name) -> Self {
                Self { keys: enc.keys }
            }
        }

        #[derive(Clone)]
        pub(crate) struct $dec_name {
            keys: $keys_ty,
        }

        impl cipher::BlockSizeUser for $dec_name {
            type BlockSize = $block_size;
        }

        impl cipher::ParBlocksSizeUser for $dec_name {
            type ParBlocksSize = $par_size;
        }

        impl cipher::KeySizeUser for $dec_name {
            type KeySize = $key_size;
        }

        impl cipher::KeyInit for $dec_name {
            #[inline]
            fn new(key: &cipher::Key<Self>) -> Self {
                let mut keys: $keys_ty = <$keys_ty>::default();
                $inv_keys(key.as_ref(), &mut keys);
                Self { keys }
            }
        }

        impl cipher::BlockCipherDecBackend for $dec_name {
            #[inline(always)]
            fn decrypt_block(&self, block: cipher::inout::InOut<'_, '_, cipher::Block<Self>>) {
                $decrypt(&self.keys, block)
            }

            /*
            #[inline(always)]
            fn decrypt_par_blocks(
                &self,
                blocks: cipher::inout::InOut<'_, '_, cipher::ParBlocks<Self>>,
            ) {
                $decrypt_par(&self.keys, blocks)
            }
            */
        }
    };
}

impl_backends!(
    enc_name = Kalyna_128_128_BackEnc,
    dec_name = Kalyna_128_128_BackDec,
    key_size = U16,
    keys_ty = Kalyna_128_128_RoundKeys,
    par_size = U1,
    block_size = U16,
    expand_keys = expand::expand_key::<U16, U11, U16>,
    inv_keys = expand::expand_key::<U16, U11, U16>,
    encrypt = encdec::encrypt::<U11, Self>,
    decrypt = encdec::decrypt::<U11, Self>,
);

impl_backends!(
    enc_name = Kalyna_128_256_BackEnc,
    dec_name = Kalyna_128_256_BackDec,
    key_size = U32,
    keys_ty = Kalyna_128_256_RoundKeys,
    par_size = U1,
    block_size = U16,
    expand_keys = expand::expand_key::<U32, U15, U16>,
    inv_keys = expand::expand_key::<U32, U15, U16>,
    encrypt = encdec::encrypt::<U15, Self>,
    decrypt = encdec::decrypt::<U15, Self>,
);

impl_backends!(
    enc_name = Kalyna_256_256_BackEnc,
    dec_name = Kalyna_256_256_BackDec,
    key_size = U32,
    keys_ty = Kalyna_256_256_RoundKeys,
    par_size = U1,
    block_size = U32,
    expand_keys = expand::expand_key::<U32, U15, U32>,
    inv_keys = expand::expand_key::<U32, U15, U32>,
    encrypt = encdec::encrypt::<U15, Self>,
    decrypt = encdec::decrypt::<U15, Self>,
);

impl_backends!(
    enc_name = Kalyna_256_512_BackEnc,
    dec_name = Kalyna_256_512_BackDec,
    key_size = U64,
    keys_ty = Kalyna_256_512_RoundKeys,
    par_size = U1,
    block_size = U32,
    expand_keys = expand::expand_key::<U64, U19, U32>,
    inv_keys = expand::expand_key::<U64, U19, U32>,
    encrypt = encdec::encrypt::<U19, Self>,
    decrypt = encdec::decrypt::<U19, Self>,
);

impl_backends!(
    enc_name = Kalyna_512_512_BackEnc,
    dec_name = Kalyna_512_512_BackDec,
    key_size = U64,
    keys_ty = Kalyna_512_512_RoundKeys,
    par_size = U1,
    block_size = U64,
    expand_keys = expand::expand_key::<U64, U19, U64>,
    inv_keys = expand::expand_key::<U64, U19, U64>,
    encrypt = encdec::encrypt::<U19, Self>,
    decrypt = encdec::decrypt::<U19, Self>,
);

macro_rules! define_kalyna_impl {
    (
        $name:ident,
        $name_enc:ident,
        $name_dec:ident,
        $name_back_enc:ident,
        $name_back_dec:ident,
        $key_size:ty,
        $block_size:ty,
        $rounds:tt,
        $doc:expr $(,)?
    ) => {
        #[doc=$doc]
        #[doc = "block cipher"]
        #[derive(Clone)]
        pub struct $name {
            encrypt: $name_back_enc,
            decrypt: $name_back_dec,
        }

        impl KeySizeUser for $name {
            type KeySize = $key_size;
        }

        impl KeyInit for $name {
            #[inline]
            fn new(key: &Key<Self>) -> Self {
                let encrypt = $name_back_enc::new(key);
                let decrypt = $name_back_dec::new(key);
                Self { encrypt, decrypt }
            }
        }

        impl From<$name_enc> for $name {
            #[inline]
            fn from(encrypt: $name_enc) -> $name {
                let encrypt = encrypt.backend.clone();
                let decrypt = encrypt.clone().into();
                Self { encrypt, decrypt }
            }
        }

        impl From<&$name_enc> for $name {
            #[inline]
            fn from(encrypt: &$name_enc) -> $name {
                let encrypt = encrypt.backend.clone();
                let decrypt = encrypt.clone().into();
                Self { encrypt, decrypt }
            }
        }

        impl BlockSizeUser for $name {
            type BlockSize = $block_size;
        }

        impl BlockCipherEncrypt for $name {
            fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = $block_size>) {
                f.call(&self.encrypt)
            }
        }

        impl BlockCipherDecrypt for $name {
            fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = $block_size>) {
                f.call(&self.decrypt)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }

        impl AlgorithmName for $name {
            fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        }

        #[doc=$doc]
        #[doc = "block cipher (encrypt-only)"]
        #[derive(Clone)]
        pub struct $name_enc {
            backend: $name_back_enc,
        }

        impl KeySizeUser for $name_enc {
            type KeySize = $key_size;
        }

        impl KeyInit for $name_enc {
            #[inline]
            fn new(key: &Key<Self>) -> Self {
                let backend = $name_back_enc::new(key);
                Self { backend }
            }
        }

        impl BlockSizeUser for $name_enc {
            type BlockSize = $block_size;
        }

        impl BlockCipherEncrypt for $name_enc {
            fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = $block_size>) {
                f.call(&self.backend)
            }
        }

        impl fmt::Debug for $name_enc {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
                f.write_str(concat!(stringify!($name_enc), " { .. }"))
            }
        }

        impl AlgorithmName for $name_enc {
            fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name_enc))
            }
        }

        #[doc=$doc]
        #[doc = "block cipher (decrypt-only)"]
        #[derive(Clone)]
        pub struct $name_dec {
            backend: $name_back_dec,
        }

        impl KeySizeUser for $name_dec {
            type KeySize = $key_size;
        }

        impl KeyInit for $name_dec {
            #[inline]
            fn new(key: &Key<Self>) -> Self {
                let backend = $name_back_dec::new(key);
                Self { backend }
            }
        }

        impl From<$name_enc> for $name_dec {
            #[inline]
            fn from(enc: $name_enc) -> $name_dec {
                Self::from(&enc)
            }
        }

        impl From<&$name_enc> for $name_dec {
            fn from(encrypt: &$name_enc) -> $name_dec {
                let backend = encrypt.backend.clone().into();
                Self { backend }
            }
        }

        impl BlockSizeUser for $name_dec {
            type BlockSize = $block_size;
        }

        impl BlockCipherDecrypt for $name_dec {
            fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = $block_size>) {
                f.call(&self.backend);
            }
        }

        impl fmt::Debug for $name_dec {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
                f.write_str(concat!(stringify!($name_dec), " { .. }"))
            }
        }

        impl AlgorithmName for $name_dec {
            fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name_dec))
            }
        }
    };
}

define_kalyna_impl!(
    Kalyna128_128,
    Kalyna_128_128_Enc,
    Kalyna_128_128_Dec,
    Kalyna_128_128_BackEnc,
    Kalyna_128_128_BackDec,
    U16,
    U16,
    11,
    "Kalyna-128-128",
);

define_kalyna_impl!(
    Kalyna128_256,
    Kalyna_128_256_Enc,
    Kalyna_128_256_Dec,
    Kalyna_128_256_BackEnc,
    Kalyna_128_256_BackDec,
    U32,
    U16,
    15,
    "Kalyna-128-256",
);

define_kalyna_impl!(
    Kalyna256_256,
    Kalyna_256_256_Enc,
    Kalyna_256_256_Dec,
    Kalyna_256_256_BackEnc,
    Kalyna_256_256_BackDec,
    U32,
    U32,
    15,
    "Kalyna-256-256",
);

define_kalyna_impl!(
    Kalyna256_512,
    Kalyna_256_512_Enc,
    Kalyna_256_512_Dec,
    Kalyna_256_512_BackEnc,
    Kalyna_256_512_BackDec,
    U64,
    U32,
    19,
    "Kalyna-256-512",
);

define_kalyna_impl!(
    Kalyna512_512,
    Kalyna_512_512_Enc,
    Kalyna_512_512_Dec,
    Kalyna_512_512_BackEnc,
    Kalyna_512_512_BackDec,
    U64,
    U64,
    19,
    "Kalyna-512-512",
);
