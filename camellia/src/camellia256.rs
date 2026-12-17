use crate::{
    Camellia256,
    utils::{get_subkeys34, set_ka, set_kb},
};
use cipher::{AlgorithmName, Key, KeyInit};
use core::{fmt, marker::PhantomData};

impl KeyInit for Camellia256 {
    fn new(key: &Key<Self>) -> Self {
        let (chunks, tail) = key.as_chunks();
        assert!(tail.is_empty());

        let kl = (u64::from_be_bytes(chunks[0]), u64::from_be_bytes(chunks[1]));
        let kr = (u64::from_be_bytes(chunks[2]), u64::from_be_bytes(chunks[3]));

        let ka = set_ka(kl, kr);
        let kb = set_kb(ka, kr);

        Self {
            k: get_subkeys34(kl, kr, ka, kb),
            _pd: PhantomData,
        }
    }
}

impl fmt::Debug for Camellia256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Camellia256 { ... }")
    }
}

impl AlgorithmName for Camellia256 {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Camellia256")
    }
}
