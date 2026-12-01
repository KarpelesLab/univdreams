//! AES-128 (FIPS 197) in CBC mode, for firmware containers whose
//! payloads are encrypted with published keys.

// Table indices are bytes.
#![allow(clippy::cast_possible_truncation, clippy::needless_range_loop)]

/// The S-box.
const SBOX: [u8; 256] = sbox();

/// The inverse S-box.
const INV_SBOX: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
};

/// `x` times each byte, for the (inverse) MixColumns factors.
const fn mul_table(x: u8) -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = gmul(i as u8, x);
        i += 1;
    }
    t
}

const M2: [u8; 256] = mul_table(2);
const M3: [u8; 256] = mul_table(3);
const M9: [u8; 256] = mul_table(9);
const M11: [u8; 256] = mul_table(11);
const M13: [u8; 256] = mul_table(13);
const M14: [u8; 256] = mul_table(14);

/// Multiply in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    p
}

/// The S-box from its definition: the multiplicative inverse, then the
/// affine map. `p` walks the powers of 3 and `q` those of its inverse,
/// so `q` is `p`'s inverse throughout.
const fn sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        p ^= (p << 1) ^ if p & 0x80 != 0 { 0x1B } else { 0 };
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        s[p as usize] =
            q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63;
        if p == 1 {
            break;
        }
    }
    s[0] = 0x63;
    s
}

/// An expanded AES-128 key.
#[derive(Debug, Clone)]
pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Self {
        let mut w = [[0u8; 4]; 44];
        for (i, word) in w.iter_mut().take(4).enumerate() {
            word.copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        let mut rcon = 1u8;
        for i in 4..44 {
            let mut t = w[i - 1];
            if i % 4 == 0 {
                t = [
                    SBOX[t[1] as usize] ^ rcon,
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                    SBOX[t[0] as usize],
                ];
                rcon = gmul(rcon, 2);
            }
            for j in 0..4 {
                w[i][j] = w[i - 4][j] ^ t[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 11];
        for (r, rk) in round_keys.iter_mut().enumerate() {
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Aes128 { round_keys }
    }

    fn add(state: &mut [u8; 16], rk: &[u8; 16]) {
        for (s, k) in state.iter_mut().zip(rk) {
            *s ^= k;
        }
    }

    /// Encrypt one block.
    #[must_use]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        Self::add(&mut s, &self.round_keys[0]);
        for round in 1..=10 {
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            // ShiftRows: row r of column c moves to column c - r.
            let t = s;
            for c in 0..4 {
                for r in 0..4 {
                    s[4 * c + r] = t[4 * ((c + r) % 4) + r];
                }
            }
            if round != 10 {
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    s[4 * c] = M2[a[0] as usize] ^ M3[a[1] as usize] ^ a[2] ^ a[3];
                    s[4 * c + 1] = a[0] ^ M2[a[1] as usize] ^ M3[a[2] as usize] ^ a[3];
                    s[4 * c + 2] = a[0] ^ a[1] ^ M2[a[2] as usize] ^ M3[a[3] as usize];
                    s[4 * c + 3] = M3[a[0] as usize] ^ a[1] ^ a[2] ^ M2[a[3] as usize];
                }
            }
            Self::add(&mut s, &self.round_keys[round]);
        }
        s
    }

    /// Decrypt one block.
    #[must_use]
    pub fn decrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        Self::add(&mut s, &self.round_keys[10]);
        for round in (0..10).rev() {
            let t = s;
            for c in 0..4 {
                for r in 0..4 {
                    s[4 * ((c + r) % 4) + r] = t[4 * c + r];
                }
            }
            for b in &mut s {
                *b = INV_SBOX[*b as usize];
            }
            Self::add(&mut s, &self.round_keys[round]);
            if round != 0 {
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    s[4 * c] = M14[a[0] as usize]
                        ^ M11[a[1] as usize]
                        ^ M13[a[2] as usize]
                        ^ M9[a[3] as usize];
                    s[4 * c + 1] = M9[a[0] as usize]
                        ^ M14[a[1] as usize]
                        ^ M11[a[2] as usize]
                        ^ M13[a[3] as usize];
                    s[4 * c + 2] = M13[a[0] as usize]
                        ^ M9[a[1] as usize]
                        ^ M14[a[2] as usize]
                        ^ M11[a[3] as usize];
                    s[4 * c + 3] = M11[a[0] as usize]
                        ^ M13[a[1] as usize]
                        ^ M9[a[2] as usize]
                        ^ M14[a[3] as usize];
                }
            }
        }
        s
    }

    /// CBC-encrypt `data`, a whole number of blocks.
    #[must_use]
    pub fn cbc_encrypt(&self, iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
        if !data.len().is_multiple_of(16) {
            return None;
        }
        let mut prev = *iv;
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.as_chunks::<16>().0 {
            let mut b = *chunk;
            for (x, p) in b.iter_mut().zip(&prev) {
                *x ^= p;
            }
            prev = self.encrypt_block(b);
            out.extend_from_slice(&prev);
        }
        Some(out)
    }

    /// CBC-decrypt `data`, a whole number of blocks.
    #[must_use]
    pub fn cbc_decrypt(&self, iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
        if !data.len().is_multiple_of(16) {
            return None;
        }
        let mut prev = *iv;
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.as_chunks::<16>().0 {
            let mut b = self.decrypt_block(*chunk);
            for (x, p) in b.iter_mut().zip(&prev) {
                *x ^= p;
            }
            prev = *chunk;
            out.extend_from_slice(&b);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 197 appendix C.1.
    #[test]
    fn fips_197_vector() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let plain: [u8; 16] = std::array::from_fn(|i| (i as u8) * 0x11);
        let want = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let aes = Aes128::new(&key);
        assert_eq!(aes.encrypt_block(plain), want);
        assert_eq!(aes.decrypt_block(want), plain);
    }

    /// NIST SP 800-38A F.2.1, the first two blocks.
    #[test]
    fn cbc_vector() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let want = hex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2");
        let aes = Aes128::new(&key);
        assert_eq!(aes.cbc_encrypt(&iv, &plain).unwrap(), want);
        assert_eq!(aes.cbc_decrypt(&iv, &want).unwrap(), plain);
    }
}
