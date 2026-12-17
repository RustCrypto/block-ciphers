cfg_if::cfg_if!(
    if #[cfg(kuznyechik_backend = "soft")] {
        mod fused_tables;
        mod soft_big;
        use soft_big as imp;
    } else if #[cfg(kuznyechik_backend = "compact_soft")] {
        mod soft_compact;
        use soft_compact as imp;
    } else if #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
    ))] {
        mod fused_tables;
        mod x86_sse2;
        use x86_sse2 as imp;
    } else if #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
    ))] {
        mod fused_tables;
        mod aarch64_neon;
        use aarch64_neon as imp;
    } else {
        mod fused_tables;
        mod soft_big;
        use soft_big as imp;
    }
);

pub(crate) use imp::{DecKeys, EncDecKeys, EncKeys};
