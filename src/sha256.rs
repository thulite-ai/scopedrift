//! Pure-Rust FIPS-180-4 SHA-256 implementation with zero dependencies.

use std::fmt::Write as _;

/// Initial hash values defined by FIPS-180-4 section 5.3.3.
const INIT_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Compression step constants defined by FIPS-180-4 section 4.2.2.
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS-180-4 SHA-256 hasher.
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialized to the standard IV.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: INIT_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    /// Feeds bytes into the hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buffer_len > 0 {
            let needed = 64 - self.buffer_len;
            let take = needed.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buffer.get_mut(self.buffer_len..self.buffer_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.buffer_len += take;
            }
            if let Some(rest) = data.get(take..) {
                data = rest;
            } else {
                data = &[];
            }
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }

        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            self.compress(block);
        }

        if !rem.is_empty()
            && let Some(dst) = self.buffer.get_mut(..rem.len())
        {
            dst.copy_from_slice(rem);
            self.buffer_len = rem.len();
        }
    }

    /// Finalizes the hash and returns the 32-byte digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len_bytes = self.total_bytes.wrapping_mul(8).to_be_bytes();

        // Append single 0x80 byte.
        if let Some(slot) = self.buffer.get_mut(self.buffer_len) {
            *slot = 0x80;
            self.buffer_len += 1;
        }

        // If fewer than 8 bytes remain for the length, zero-fill and compress.
        if self.buffer_len > 56 {
            if let Some(tail) = self.buffer.get_mut(self.buffer_len..64) {
                tail.fill(0);
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
        }

        if let Some(pad) = self.buffer.get_mut(self.buffer_len..56) {
            pad.fill(0);
        }
        if let Some(len_dst) = self.buffer.get_mut(56..64) {
            len_dst.copy_from_slice(&bit_len_bytes);
        }
        let final_block = self.buffer;
        self.compress(&final_block);

        let mut out = [0u8; 32];
        for (chunk, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    /// Finalizes the hash and returns a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn finalize_hex(self) -> String {
        to_hex(&self.finalize())
    }

    #[allow(
        clippy::many_single_char_names,
        reason = "FIPS-180-4 section 6.2.2 working variables a..h"
    )]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut schedule = [0u32; 64];
        for (dst, &chunk) in schedule.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(chunk);
        }

        for i in 16..64 {
            let w15 = schedule.get(i - 15).copied().unwrap_or(0);
            let w2 = schedule.get(i - 2).copied().unwrap_or(0);
            let w16 = schedule.get(i - 16).copied().unwrap_or(0);
            let w7 = schedule.get(i - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = schedule.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for (&ki, &wi) in K.iter().zip(&schedule) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let updated = [a, b, c, d, e, f, g, h];
        for (dst, add) in self.state.iter_mut().zip(updated) {
            *dst = dst.wrapping_add(add);
        }
    }
}

/// Computes the raw 32-byte SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes the 64-character lowercase hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

/// Encodes a 32-byte digest as a 64-character lowercase hex string.
#[must_use]
pub fn to_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Returns `true` if `s` is a valid 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
