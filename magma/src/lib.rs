//! Pure Rust implementation of the [Magma] block cipher defined in GOST 28147-89
//! and [GOST R 34.12-2015].
//!
//! # ⚠️ Security Warning: Hazmat!
//!
//! This crate implements only the low-level block cipher function, and is intended
//! for use for implementing higher-level constructions *only*. It is NOT
//! intended for direct use in applications.
//!
//! USE AT YOUR OWN RISK!
//!
//! # Examples
//! ```
//! use magma::Magma;
//! use magma::cipher::{Array, BlockCipherEncrypt, BlockCipherDecrypt, KeyInit};
//! use hex_literal::hex;
//!
//! // Example vector from GOST 34.12-2018
//! let key = hex!(
//!     "FFEEDDCCBBAA99887766554433221100"
//!     "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF"
//! );
//! let plaintext = hex!("FEDCBA9876543210");
//! let ciphertext = hex!("4EE901E5C2D8CA3D");
//!
//! let cipher = Magma::new(&key.into());
//!
//! let mut block = Array::clone_from_slice(&plaintext);
//! cipher.encrypt_block(&mut block);
//! assert_eq!(&ciphertext, block.as_slice());
//!
//! cipher.decrypt_block(&mut block);
//! assert_eq!(&plaintext, block.as_slice());
//! ```
//!
//! [Magma]: https://en.wikipedia.org/wiki/GOST_(block_cipher)
//! [GOST R 34.12-2015]: https://tc26.ru/standard/gost/GOST_R_3412-2015.pdf
#![no_std]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

pub use cipher;

use cipher::{
    AlgorithmName, Array, Block, BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt,
    BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, InOut, Key,
    KeyInit, KeySizeUser, ParBlocksSizeUser,
    array::ArraySize,
    consts::{U1, U8, U32},
};
use core::{fmt, marker::PhantomData};

#[cfg(feature = "zeroize")]
use cipher::zeroize::{Zeroize, ZeroizeOnDrop};

mod sboxes;
mod variants;

pub use sboxes::Sbox;
pub use variants::*;

use sboxes::SboxExt;

/// Block cipher defined in GOST 28147-89 generic over S-box
pub struct Gost89<S: Sbox> {
    key: [u32; 8],
    _p: PhantomData<S>,
}

impl<S: Sbox> KeySizeUser for Gost89<S> {
    type KeySize = U32;
}

impl<S: Sbox> KeyInit for Gost89<S> {
    #[inline]
    fn new(key: &Key<Self>) -> Self {
        Self {
            key: read_u32_be(key),
            _p: PhantomData,
        }
    }
}

impl<S: Sbox> BlockSizeUser for Gost89<S> {
    type BlockSize = U8;
}

impl<S: Sbox> ParBlocksSizeUser for Gost89<S> {
    type ParBlocksSize = U1;
}

impl<S: Sbox> BlockCipherEncBackend for Gost89<S> {
    #[inline]
    fn encrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let [mut a, mut b] = read_u32_be(block.get_in());

        for _ in 0..3 {
            for i in 0..8 {
                let t = a ^ S::g(b, self.key[i]);
                a = b;
                b = t;
            }
        }
        for i in (0..8).rev() {
            let t = a ^ S::g(b, self.key[i]);
            a = b;
            b = t;
        }
        write_u32_be([b, a], block.get_out());
    }
}

impl<S: Sbox> BlockCipherEncrypt for Gost89<S> {
    #[inline]
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = Self::BlockSize>) {
        f.call(self);
    }
}

impl<S: Sbox> BlockCipherDecBackend for Gost89<S> {
    #[inline]
    fn decrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let [mut a, mut b] = read_u32_be(block.get_in());

        for i in 0..8 {
            let t = a ^ S::g(b, self.key[i]);
            a = b;
            b = t;
        }

        for _ in 0..3 {
            for i in (0..8).rev() {
                let t = a ^ S::g(b, self.key[i]);
                a = b;
                b = t;
            }
        }
        write_u32_be([b, a], block.get_out());
    }
}

impl<S: Sbox> BlockCipherDecrypt for Gost89<S> {
    #[inline]
    fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = Self::BlockSize>) {
        f.call(self);
    }
}

impl<S: Sbox> Clone for Gost89<S> {
    fn clone(&self) -> Self {
        Self {
            key: self.key,
            _p: PhantomData,
        }
    }
}

impl<S: Sbox> fmt::Debug for Gost89<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if S::NAME == "Tc26" {
            f.write_str("Magma { ... }")
        } else {
            f.write_str("Gost89<")?;
            f.write_str(S::NAME)?;
            f.write_str("> { ... }")
        }
    }
}

impl<S: Sbox> AlgorithmName for Gost89<S> {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if S::NAME == "Tc26" {
            f.write_str("Magma")
        } else {
            f.write_str("Gost89<")?;
            f.write_str(S::NAME)?;
            f.write_str(">")
        }
    }
}

impl<S: Sbox> Drop for Gost89<S> {
    fn drop(&mut self) {
        #[cfg(feature = "zeroize")]
        self.key.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl<S: Sbox> ZeroizeOnDrop for Gost89<S> {}

fn read_u32_be<N: ArraySize, const M: usize>(src: &Array<u8, N>) -> [u32; M] {
    const { assert!(size_of::<Array<u8, N>>() == size_of::<[u32; M]>()) }

    let (chunks, tail) = src.as_chunks();
    assert!(tail.is_empty());
    core::array::from_fn(|i| u32::from_be_bytes(chunks[i]))
}

fn write_u32_be(src: [u32; 2], dst: &mut Block<Magma>) {
    let (dst_chunks, tail) = dst.as_chunks_mut();
    assert!(tail.is_empty());
    for (src, dst) in src.iter().zip(dst_chunks) {
        *dst = src.to_be_bytes();
    }
}
