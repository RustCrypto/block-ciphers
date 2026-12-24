use crate::{Block, BlockSize, Key};
use cipher::{
    BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt, BlockCipherEncBackend,
    BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, InOut, ParBlocks, ParBlocksSizeUser,
    consts::U16,
};

mod inner;

use inner::RoundKeys;

#[derive(Clone)]
pub(crate) struct EncDecKeys {
    enc_rk: RoundKeys,
    dec_rk: RoundKeys,
}

#[derive(Clone)]
pub(crate) struct EncKeys {
    enc_rk: RoundKeys,
}

#[derive(Clone)]
pub(crate) struct DecKeys {
    dec_rk: RoundKeys,
}

impl EncKeys {
    pub fn new(key: &Key) -> Self {
        // SAFETY: the method is called only after appropriate target feature checks
        let enc_rk = unsafe { inner::expand_enc_keys(key) };
        Self { enc_rk }
    }
}

impl From<EncKeys> for EncDecKeys {
    fn from(EncKeys { enc_rk }: EncKeys) -> Self {
        // SAFETY: the method is called only after appropriate target feature checks
        let dec_rk = unsafe { inner::inv_enc_keys(&enc_rk) };
        Self { enc_rk, dec_rk }
    }
}

impl From<EncKeys> for DecKeys {
    fn from(EncKeys { enc_rk }: EncKeys) -> Self {
        // SAFETY: the method is called only after appropriate target feature checks
        let dec_rk = unsafe { inner::inv_enc_keys(&enc_rk) };
        Self { dec_rk }
    }
}

impl BlockCipherEncrypt for crate::Kuznyechik {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.enc_rk));
    }
}

impl BlockCipherDecrypt for crate::Kuznyechik {
    fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.dec_rk));
    }
}

impl BlockCipherEncrypt for crate::KuznyechikEnc {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.enc_rk));
    }
}

impl BlockCipherDecrypt for crate::KuznyechikDec {
    fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.dec_rk));
    }
}

struct Backend<'a>(&'a RoundKeys);

impl BlockSizeUser for Backend<'_> {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for Backend<'_> {
    type ParBlocksSize = inner::ParBlocksSize;
}

impl BlockCipherEncBackend for Backend<'_> {
    #[inline]
    fn encrypt_block(&self, block: InOut<'_, '_, Block>) {
        // SAFETY: the method is called only after appropriate target feature checks
        unsafe { inner::encrypt_block(self.0, block) }
    }

    #[inline]
    fn encrypt_par_blocks(&self, blocks: InOut<'_, '_, ParBlocks<Self>>) {
        // SAFETY: the method is called only after appropriate target feature checks
        unsafe { inner::encrypt_par_blocks(self.0, blocks) }
    }
}

impl BlockCipherDecBackend for Backend<'_> {
    #[inline]
    fn decrypt_block(&self, block: InOut<'_, '_, Block>) {
        // SAFETY: the method is called only after appropriate target feature checks
        unsafe { inner::decrypt_block(self.0, block) }
    }

    #[inline]
    fn decrypt_par_blocks(&self, blocks: InOut<'_, '_, ParBlocks<Self>>) {
        // SAFETY: the method is called only after appropriate target feature checks
        unsafe { inner::decrypt_par_blocks(self.0, blocks) }
    }
}
