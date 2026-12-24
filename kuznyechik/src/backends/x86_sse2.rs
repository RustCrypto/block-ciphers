use crate::{Block, BlockSize, Key};
use cipher::{
    BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt, BlockCipherEncBackend,
    BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, ParBlocks, ParBlocksSizeUser,
    consts::U16, inout::InOut,
};

mod inner;

use inner::{ParBlocksSize, RoundKeys};

#[derive(Clone)]
pub(crate) struct EncDecKeys {
    enc: RoundKeys,
    dec: RoundKeys,
}

#[derive(Clone)]
pub(crate) struct EncKeys(RoundKeys);

#[derive(Clone)]
pub(crate) struct DecKeys(RoundKeys);

impl EncKeys {
    pub fn new(key: &Key) -> Self {
        // SAFETY: the method is called only after appropriate target feature checks
        let rk = unsafe { inner::expand_enc_keys(key) };
        Self(rk)
    }
}

impl From<EncKeys> for EncDecKeys {
    fn from(enc: EncKeys) -> Self {
        // SAFETY: the backend is created only after appropriate target feature checks
        let dec = unsafe { inner::inv_enc_keys(&enc.0) };
        Self { dec, enc: enc.0 }
    }
}

impl From<EncKeys> for DecKeys {
    fn from(enc: EncKeys) -> Self {
        // SAFETY: the backend is created only after appropriate target feature checks
        let dec = unsafe { inner::inv_enc_keys(&enc.0) };
        Self(dec)
    }
}

impl BlockCipherEncrypt for crate::Kuznyechik {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.enc));
    }
}

impl BlockCipherDecrypt for crate::Kuznyechik {
    fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.dec));
    }
}

impl BlockCipherEncrypt for crate::KuznyechikEnc {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.0));
    }
}

impl BlockCipherDecrypt for crate::KuznyechikDec {
    fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = BlockSize>) {
        f.call(&Backend(&self.keys.0));
    }
}

pub(crate) struct Backend<'a>(pub(crate) &'a RoundKeys);

impl BlockSizeUser for Backend<'_> {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for Backend<'_> {
    type ParBlocksSize = ParBlocksSize;
}

impl BlockCipherEncBackend for Backend<'_> {
    #[inline(always)]
    fn encrypt_block(&self, block: InOut<'_, '_, Block>) {
        // SAFETY: the backend is created only after appropriate target feature checks
        unsafe { inner::encrypt_block(self.0, block) }
    }

    #[inline(always)]
    fn encrypt_par_blocks(&self, blocks: InOut<'_, '_, ParBlocks<Self>>) {
        // SAFETY: the backend is created only after appropriate target feature checks
        unsafe { inner::encrypt_par_blocks(self.0, blocks) }
    }
}

impl BlockCipherDecBackend for Backend<'_> {
    #[inline(always)]
    fn decrypt_block(&self, block: InOut<'_, '_, Block>) {
        // SAFETY: the backend is created only after appropriate target feature checks
        unsafe { inner::decrypt_block(self.0, block) }
    }

    #[inline(always)]
    fn decrypt_par_blocks(&self, blocks: InOut<'_, '_, ParBlocks<Self>>) {
        // SAFETY: the backend is created only after appropriate target feature checks
        unsafe { inner::decrypt_par_blocks(self.0, blocks) }
    }
}
