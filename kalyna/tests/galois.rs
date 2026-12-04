//! Equivalence tests for two multiplication functions in the Galois field
//! GF(2^8) with the irreducible polynomial P(x) = x^8 + x^4 + x^3 + x^2 + 1
//! (0x11D), as used by Kalyna-128.
//!
//! `mul_a` is the bit-by-bit reference implementation, and `mul_b` is
//! [`kalyna_cipher::encdec::gf_multiplication`], the one actually used by
//! the cipher.
//!
//! All tests are exhaustive, with no random sampling: the equivalence tests
//! cover all 65 536 pairs `(u8, u8)` and the algebra-law tests cover all
//! 16 777 216 triples `(u8, u8, u8)`.
//!
//! Run with:
//!
//! ```sh
//! cargo test -p kalyna-cipher --test galois
//! ```

/// The two functions to compare.
mod fns {
    /// First multiplication function: the bit-by-bit reference implementation.
    pub fn mul_a(a: u8, b: u8) -> u8 {
        super::mul_ref(a, b)
    }

    /// Second multiplication function: `gf_multiplication` from
    /// `kalyna/src/encdec.rs`.
    pub fn mul_b(a: u8, b: u8) -> u8 {
        kalyna_cipher::encdec::gf_multiplication(a, b)
    }
}

/// Bit-by-bit reference multiplication in GF(2^8) / (0x11D), used as an
/// independent oracle: comparing both functions against it also catches a
/// bug they could share with each other.
fn mul_ref(a: u8, b: u8) -> u8 {
    let (mut a, mut b) = (u16::from(a), u16::from(b));
    let mut c = 0u16;
    while b != 0 {
        if b & 1 != 0 {
            c ^= a;
        }
        a <<= 1;
        if a & 0x100 != 0 {
            // x^8 = x^4 + x^3 + x^2 + 1 (reduction by 0x11D, which also
            // clears bit 8 of the temporary value).
            a ^= 0x11D;
        }
        b >>= 1;
    }
    c as u8
}

/// Returns the first `(a, b, f(a, b), g(a, b))` where `f` and `g` disagree.
fn exhaustive_mismatch<F, G>(f: F, g: G) -> Option<(u8, u8, u8, u8)>
where
    F: Fn(u8, u8) -> u8,
    G: Fn(u8, u8) -> u8,
{
    for a in u8::MIN..=u8::MAX {
        for b in u8::MIN..=u8::MAX {
            if f(a, b) != g(a, b) {
                return Some((a, b, f(a, b), g(a, b)));
            }
        }
    }
    None
}

/// Full multiplication table of `f`, indexed as
/// `table[a as usize * 256 + b as usize]`. Building it once turns the
/// triple-based law checks into table lookups.
fn multiplication_table(f: fn(u8, u8) -> u8) -> [u8; 65536] {
    let mut table = [0u8; 65536];
    for a in u8::MIN..=u8::MAX {
        for b in u8::MIN..=u8::MAX {
            table[a as usize * 256 + b as usize] = f(a, b);
        }
    }
    table
}

#[inline]
fn get(t: &[u8; 65536], a: u8, b: u8) -> u8 {
    t[a as usize * 256 + b as usize]
}

/// The two functions under test, as function pointers.
const FNS: &[(fn(u8, u8) -> u8, &str)] = &[(fns::mul_a, "mul_a"), (fns::mul_b, "mul_b")];

#[test]
fn mul_a_matches_mul_b() {
    let mismatch = exhaustive_mismatch(fns::mul_a, fns::mul_b);
    assert_eq!(
        mismatch, None,
        "mismatch (a, b, mul_a, mul_b): {mismatch:?}"
    );
}

#[test]
fn mul_a_matches_reference() {
    let mismatch = exhaustive_mismatch(fns::mul_a, mul_ref);
    assert_eq!(mismatch, None, "mismatch (a, b, mul_a, ref): {mismatch:?}");
}

#[test]
fn mul_b_matches_reference() {
    let mismatch = exhaustive_mismatch(fns::mul_b, mul_ref);
    assert_eq!(mismatch, None, "mismatch (a, b, mul_b, ref): {mismatch:?}");
}

#[test]
fn identity_element() {
    for (f, name) in FNS {
        let t = multiplication_table(*f);
        for a in u8::MIN..=u8::MAX {
            assert_eq!(get(&t, a, 0x01), a, "{name}({a:#04x}, 1)");
        }
    }
}

#[test]
fn zero_is_absorbing() {
    for (f, name) in FNS {
        let t = multiplication_table(*f);
        for a in u8::MIN..=u8::MAX {
            assert_eq!(get(&t, a, 0x00), 0, "{name}({a:#04x}, 0)");
        }
    }
}

#[test]
fn commutative() {
    for (f, name) in FNS {
        let t = multiplication_table(*f);
        for a in u8::MIN..=u8::MAX {
            for b in u8::MIN..=u8::MAX {
                assert_eq!(get(&t, a, b), get(&t, b, a), "{name}({a:#04x}, {b:#04x})");
            }
        }
    }
}

#[test]
fn associative() {
    for (f, name) in FNS {
        let t = multiplication_table(*f);
        for a in u8::MIN..=u8::MAX {
            for b in u8::MIN..=u8::MAX {
                for c in u8::MIN..=u8::MAX {
                    assert_eq!(
                        get(&t, get(&t, a, b), c),
                        get(&t, a, get(&t, b, c)),
                        "{name}: a={a:#04x} b={b:#04x} c={c:#04x}"
                    );
                }
            }
        }
    }
}

#[test]
fn distributive_over_xor() {
    for (f, name) in FNS {
        let t = multiplication_table(*f);
        for a in u8::MIN..=u8::MAX {
            for b in u8::MIN..=u8::MAX {
                for c in u8::MIN..=u8::MAX {
                    assert_eq!(
                        get(&t, a, b ^ c),
                        get(&t, a, b) ^ get(&t, a, c),
                        "{name}: a={a:#04x} b={b:#04x} c={c:#04x}"
                    );
                }
            }
        }
    }
}

#[test]
fn every_nonzero_element_has_a_unique_inverse() {
    for (f, name) in FNS {
        let t = multiplication_table(*f);
        for a in 1..=u8::MAX {
            let mut count = 0;
            for b in 1..=u8::MAX {
                if get(&t, a, b) == 0x01 {
                    count += 1;
                }
            }
            assert_eq!(count, 1, "{name}: a={a:#04x} has {count} inverse(s)");
        }
    }
}

/// Vectors computed with two independent reference implementations and
/// spot-checked by hand, e.g.:
/// - `0x57 * 0x02` = x^7 + x^5 + x^3 + x = `0xAE`
/// - `0x80 * 0x80` = x^14 mod P = x^4 + x + 1 = `0x13`
const VECTORS: &[(u8, u8, u8)] = &[
    (0x01, 0x01, 0x01),
    (0x02, 0x02, 0x04),
    (0x03, 0x03, 0x05),
    (0x57, 0x02, 0xAE),
    (0x57, 0x03, 0xF9),
    (0x80, 0x80, 0x13),
    (0x83, 0x83, 0x16),
    (0xFF, 0x2A, 0xDE),
    (0xAB, 0xCD, 0xAE),
    (0xFE, 0x57, 0xEA),
];

#[test]
fn known_vectors() {
    for &(a, b, expected) in VECTORS {
        assert_eq!(fns::mul_a(a, b), expected, "mul_a({a:#04x}, {b:#04x})");
        assert_eq!(fns::mul_b(a, b), expected, "mul_b({a:#04x}, {b:#04x})");
    }
}

/// Validates the oracle itself; must pass even before `mul_b` exists.
#[test]
fn reference_matches_known_vectors() {
    for &(a, b, expected) in VECTORS {
        assert_eq!(mul_ref(a, b), expected, "ref({a:#04x}, {b:#04x})");
    }
}
