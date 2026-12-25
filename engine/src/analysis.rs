//! Analysis tools: hashes, entropy, byte histograms, string and indicator
//! extraction, signature carving and file comparison. Everything streams
//! through a [`ChunkedBuffer`], so memory use stays bounded on large files.

use crate::document::{ChunkedBuffer, Control};

const CHUNK: usize = 1 << 20;

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];
const H256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const H512: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
const MD5_T: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

trait Compress {
    const BLOCK: usize;
    const LEN_BYTES: usize;
    const BIG_ENDIAN_LEN: bool;
    fn block(&mut self, b: &[u8]);
    fn digest(&self) -> Vec<u8>;
}

struct Hasher<T: Compress> {
    st: T,
    buf: Vec<u8>,
    total: u128,
}

impl<T: Compress> Hasher<T> {
    fn new(st: T) -> Self {
        Hasher {
            st,
            buf: Vec::new(),
            total: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total += data.len() as u128;
        self.buf.extend_from_slice(data);
        let full = self.buf.len() / T::BLOCK * T::BLOCK;
        for chunk in self.buf[..full].chunks(T::BLOCK) {
            self.st.block(chunk);
        }
        self.buf.drain(..full);
    }

    fn finish(mut self) -> String {
        let bits = self.total * 8;
        self.buf.push(0x80);
        while (self.buf.len() + T::LEN_BYTES) % T::BLOCK != 0 {
            self.buf.push(0);
        }
        if T::BIG_ENDIAN_LEN {
            self.buf
                .extend_from_slice(&bits.to_be_bytes()[16 - T::LEN_BYTES..]);
        } else {
            self.buf
                .extend_from_slice(&bits.to_le_bytes()[..T::LEN_BYTES]);
        }
        for chunk in self.buf.chunks(T::BLOCK) {
            self.st.block(chunk);
        }
        self.st
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

struct Md5([u32; 4]);

impl Compress for Md5 {
    const BLOCK: usize = 64;
    const LEN_BYTES: usize = 8;
    const BIG_ENDIAN_LEN: bool = false;

    fn block(&mut self, b: &[u8]) {
        const S: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        let [mut a, mut bb, mut c, mut d] = self.0;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((bb & c) | (!bb & d), i),
                1 => ((d & bb) | (!d & c), (5 * i + 1) % 16),
                2 => (bb ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (bb | !d), (7 * i) % 16),
            };
            let shift = S[(i / 16) * 4 + i % 4];
            let sum = a
                .wrapping_add(f)
                .wrapping_add(MD5_T[i])
                .wrapping_add(m[g])
                .rotate_left(shift);
            a = d;
            d = c;
            c = bb;
            bb = bb.wrapping_add(sum);
        }
        self.0[0] = self.0[0].wrapping_add(a);
        self.0[1] = self.0[1].wrapping_add(bb);
        self.0[2] = self.0[2].wrapping_add(c);
        self.0[3] = self.0[3].wrapping_add(d);
    }

    fn digest(&self) -> Vec<u8> {
        self.0.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
}

struct Sha1([u32; 5]);

impl Compress for Sha1 {
    const BLOCK: usize = 64;
    const LEN_BYTES: usize = 8;
    const BIG_ENDIAN_LEN: bool = true;

    fn block(&mut self, b: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut bb, mut c, mut d, mut e] = self.0;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((bb & c) | (!bb & d), 0x5A82_7999u32),
                1 => (bb ^ c ^ d, 0x6ED9_EBA1),
                2 => ((bb & c) | (bb & d) | (c & d), 0x8F1B_BCDC),
                _ => (bb ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = bb.rotate_left(30);
            bb = a;
            a = t;
        }
        for (s, v) in self.0.iter_mut().zip([a, bb, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }

    fn digest(&self) -> Vec<u8> {
        self.0.iter().flat_map(|w| w.to_be_bytes()).collect()
    }
}

struct Sha256([u32; 8]);

impl Compress for Sha256 {
    const BLOCK: usize = 64;
    const LEN_BYTES: usize = 8;
    const BIG_ENDIAN_LEN: bool = true;

    fn block(&mut self, b: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = self.0;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for (s, x) in self.0.iter_mut().zip(v) {
            *s = s.wrapping_add(x);
        }
    }

    fn digest(&self) -> Vec<u8> {
        self.0.iter().flat_map(|w| w.to_be_bytes()).collect()
    }
}

struct Sha512([u64; 8]);

impl Compress for Sha512 {
    const BLOCK: usize = 128;
    const LEN_BYTES: usize = 16;
    const BIG_ENDIAN_LEN: bool = true;

    fn block(&mut self, b: &[u8]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[8 * i..8 * i + 8]);
            w[i] = u64::from_be_bytes(x);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = self.0;
        for i in 0..80 {
            let s1 = v[4].rotate_right(14) ^ v[4].rotate_right(18) ^ v[4].rotate_right(41);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(28) ^ v[0].rotate_right(34) ^ v[0].rotate_right(39);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for (s, x) in self.0.iter_mut().zip(v) {
            *s = s.wrapping_add(x);
        }
    }

    fn digest(&self) -> Vec<u8> {
        self.0.iter().flat_map(|w| w.to_be_bytes()).collect()
    }
}

fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    table
}

/// CRC-32, MD5, SHA-1, SHA-256 and SHA-512 of `[offset, offset + len)`
/// (clamped to the data), computed in a single streaming pass.
pub fn hash_range(buffer: &ChunkedBuffer, offset: u64, len: u64) -> Vec<(&'static str, String)> {
    hash_range_ctl(buffer, offset, len, &Control::new())
}

/// Like [`hash_range`], with progress and cancellation (a cancelled run returns
/// digests of the part read so far, which callers should discard).
pub fn hash_range_ctl(
    buffer: &ChunkedBuffer,
    offset: u64,
    len: u64,
    ctl: &Control,
) -> Vec<(&'static str, String)> {
    let end = offset.saturating_add(len).min(buffer.total_size());
    let table = crc32_table();
    let mut crc = 0xFFFF_FFFFu32;
    let mut md5 = Hasher::new(Md5([0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476]));
    let mut sha1 = Hasher::new(Sha1([
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ]));
    let mut sha256 = Hasher::new(Sha256(H256));
    let mut sha512 = Hasher::new(Sha512(H512));

    let mut pos = offset;
    while pos < end && !ctl.cancelled() {
        let n = (end - pos).min(CHUNK as u64) as usize;
        let data = buffer.read_slice(pos, n);
        if data.is_empty() {
            break;
        }
        for &b in &data {
            crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
        }
        md5.update(&data);
        sha1.update(&data);
        sha256.update(&data);
        sha512.update(&data);
        pos += data.len() as u64;
        ctl.report(pos - offset, end - offset);
    }
    vec![
        ("CRC-32", format!("{:08x}", !crc)),
        ("MD5", md5.finish()),
        ("SHA-1", sha1.finish()),
        ("SHA-256", sha256.finish()),
        ("SHA-512", sha512.finish()),
    ]
}

/// Shannon entropy in bits per byte (0.0 to 8.0) from per-byte-value counts.
/// Shared by `entropy_of` and the command line's streaming statistics.
pub fn entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Shannon entropy in bits per byte (0.0 to 8.0).
pub fn entropy_of(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_counts(&counts, data.len() as u64)
}

/// Entropy of `blocks` equal slices of the data, reading every byte.
pub fn entropy_blocks(buffer: &ChunkedBuffer, blocks: usize) -> Vec<f32> {
    entropy_blocks_ctl(buffer, blocks, &Control::new())
}

pub fn entropy_blocks_ctl(buffer: &ChunkedBuffer, blocks: usize, ctl: &Control) -> Vec<f32> {
    let total = buffer.total_size();
    if total == 0 || blocks == 0 {
        return Vec::new();
    }
    let blocks = blocks.min(total as usize).max(1);
    let per = total / blocks as u64;
    let mut out = Vec::with_capacity(blocks);
    for i in 0..blocks as u64 {
        if ctl.cancelled() {
            break;
        }
        let start = i * per;
        let len = if i + 1 == blocks as u64 {
            total - start
        } else {
            per
        };
        let mut counts = [0u64; 256];
        let mut done = 0u64;
        while done < len && !ctl.cancelled() {
            let chunk = buffer.read_slice(start + done, (len - done).min(CHUNK as u64) as usize);
            if chunk.is_empty() {
                break;
            }
            for &c in &chunk {
                counts[usize::from(c)] += 1;
            }
            done += chunk.len() as u64;
        }
        out.push(entropy_from_counts(&counts, done) as f32);
        ctl.report(i + 1, blocks as u64);
    }
    out
}

/// Count of every byte value in `[offset, offset + len)`, looking at no more
/// than 256 MiB.
pub fn histogram(buffer: &ChunkedBuffer, offset: u64, len: u64) -> Vec<u64> {
    histogram_ctl(buffer, offset, len, &Control::new())
}

pub fn histogram_ctl(buffer: &ChunkedBuffer, offset: u64, len: u64, ctl: &Control) -> Vec<u64> {
    let mut counts = vec![0u64; 256];
    let end = offset
        .saturating_add(len.min(256 << 20))
        .min(buffer.total_size());
    let mut pos = offset;
    while pos < end && !ctl.cancelled() {
        let n = (end - pos).min(CHUNK as u64) as usize;
        let data = buffer.read_slice(pos, n);
        if data.is_empty() {
            break;
        }
        for &b in &data {
            counts[b as usize] += 1;
        }
        pos += data.len() as u64;
        ctl.report(pos - offset, end - offset);
    }
    counts
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringHit {
    pub offset: u64,
    pub byte_len: u64,
    pub text: String,
    pub wide: bool,
    pub kind: &'static str,
}

const TEXT_CAP: usize = 1024;

fn is_text_byte(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t'
}

fn is_domain(s: &str) -> bool {
    const FILE_EXTENSIONS: &[&str] = &[
        "txt", "dll", "exe", "sys", "bin", "dat", "log", "png", "jpg", "gif", "ini", "cfg", "xml",
        "json", "so", "py", "js", "tmp", "doc", "pdf", "zip", "lib", "obj", "cpp", "rs", "go",
        "html", "htm", "css", "md", "sh", "bat", "pyc", "o", "a", "db",
    ];
    if s.len() > 253 || !s.contains('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let ok_label = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !labels.iter().all(ok_label) {
        return false;
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    tld.len() >= 2
        && tld.len() <= 24
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && !FILE_EXTENSIONS.contains(&tld.as_str())
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u8>().is_ok()
        })
}

fn classify_token(t: &str) -> Option<&'static str> {
    if t.len() < 4 {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if ["http://", "https://", "ftp://", "ftps://"]
        .iter()
        .any(|p| lower.starts_with(p))
        && t.len() > 8
    {
        return Some("URL");
    }
    if let Some((local, domain)) = t.split_once('@') {
        let local_ok = !local.is_empty()
            && local
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c));
        if local_ok && is_domain(domain) {
            return Some("Email");
        }
    }
    if is_ipv4(t) {
        return Some("IPv4");
    }
    if ["hkey_", "hklm\\", "hkcu\\", "hkcr\\", "software\\"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return Some("Registry");
    }
    let b = t.as_bytes();
    let win_path = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    if win_path || t.starts_with("\\\\") {
        return Some("Path");
    }
    if t.starts_with('/') && t.matches('/').count() >= 2 {
        return Some("Path");
    }
    if is_domain(t) {
        return Some("Domain");
    }
    None
}

/// Indicator kind of the first recognised token in `text`
/// (URL, Email, IPv4, Registry, Path or Domain), or `""`.
pub fn classify(text: &str) -> &'static str {
    text.split(|c: char| c.is_whitespace() || "\"'<>()[]{},;|=".contains(c))
        .filter_map(|t| classify_token(t.trim_matches(|c| c == '.' || c == ':')))
        .next()
        .unwrap_or("")
}

struct Scanner {
    min: usize,
    wide_on: bool,
    limit: usize,
    hits: Vec<StringHit>,
    a_start: u64,
    a_len: u64,
    a_text: Vec<u8>,
    w_start: u64,
    w_chars: u64,
    w_text: String,
    w_pending: Option<u8>,
}

impl Scanner {
    fn push(&mut self, offset: u64, byte_len: u64, text: String, wide: bool) {
        let kind = classify(&text);
        self.hits.push(StringHit {
            offset,
            byte_len,
            text,
            wide,
            kind,
        });
    }

    fn flush_ascii(&mut self) {
        if self.a_len as usize >= self.min {
            let text = String::from_utf8_lossy(&self.a_text).into_owned();
            self.push(self.a_start, self.a_len, text, false);
        }
        self.a_len = 0;
        self.a_text.clear();
    }

    fn flush_wide(&mut self) {
        if self.w_chars as usize >= self.min {
            let text = std::mem::take(&mut self.w_text);
            self.push(self.w_start, self.w_chars * 2, text, true);
        }
        self.w_chars = 0;
        self.w_text.clear();
        self.w_pending = None;
    }

    fn feed(&mut self, base: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let o = base + i as u64;
            if is_text_byte(b) {
                if self.a_len == 0 {
                    self.a_start = o;
                }
                self.a_len += 1;
                if self.a_text.len() < TEXT_CAP {
                    self.a_text.push(b);
                }
            } else {
                self.flush_ascii();
            }
            if !self.wide_on {
                continue;
            }
            if let Some(lo) = self.w_pending.take() {
                if b == 0 {
                    self.w_chars += 1;
                    if self.w_text.len() < TEXT_CAP {
                        self.w_text.push(lo as char);
                    }
                    continue;
                }
                self.flush_wide();
            }
            if is_text_byte(b) {
                if self.w_chars == 0 {
                    self.w_start = o;
                }
                self.w_pending = Some(b);
            } else {
                self.flush_wide();
            }
        }
    }
}

/// ASCII (and optionally UTF-16LE) strings of at least `min_len`
/// characters, in file order, each tagged with an indicator kind.
pub fn extract_strings(
    buffer: &ChunkedBuffer,
    min_len: usize,
    include_wide: bool,
    limit: usize,
) -> Vec<StringHit> {
    extract_strings_ctl(buffer, min_len, include_wide, limit, &Control::new())
}

pub fn extract_strings_ctl(
    buffer: &ChunkedBuffer,
    min_len: usize,
    include_wide: bool,
    limit: usize,
    ctl: &Control,
) -> Vec<StringHit> {
    let mut sc = Scanner {
        min: min_len.max(2),
        wide_on: include_wide,
        limit,
        hits: Vec::new(),
        a_start: 0,
        a_len: 0,
        a_text: Vec::new(),
        w_start: 0,
        w_chars: 0,
        w_text: String::new(),
        w_pending: None,
    };
    let total = buffer.total_size();
    let mut pos = 0u64;
    while pos < total && sc.hits.len() < sc.limit && !ctl.cancelled() {
        let data = buffer.read_slice(pos, CHUNK);
        if data.is_empty() {
            break;
        }
        sc.feed(pos, &data);
        pos += data.len() as u64;
        ctl.report(pos, total);
    }
    sc.flush_ascii();
    sc.flush_wide();
    sc.hits.sort_by_key(|h| h.offset);
    sc.hits.truncate(limit);
    sc.hits
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarveHit {
    pub offset: u64,
    pub size: u64,
    pub kind: &'static str,
    pub ext: &'static str,
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 4)
        .map(|x| u64::from(u32::from_le_bytes([x[0], x[1], x[2], x[3]])))
}

fn be32(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 4)
        .map(|x| u64::from(u32::from_be_bytes([x[0], x[1], x[2], x[3]])))
}

fn png_size(buf: &ChunkedBuffer, off: u64) -> Option<u64> {
    let total = buf.total_size();
    let mut p = off + 8;
    for _ in 0..100_000 {
        let hdr = buf.read_slice(p, 8);
        let len = be32(&hdr, 0)?;
        let next = p.checked_add(12 + len)?;
        if next > total {
            return None;
        }
        if hdr.get(4..8)? == b"IEND" {
            return Some(next - off);
        }
        p = next;
    }
    None
}

/// Position of the next JPEG marker inside entropy-coded data, skipping
/// byte stuffing (`FF 00`) and restart markers.
fn jpeg_next_marker(buf: &ChunkedBuffer, from: u64) -> Option<u64> {
    let total = buf.total_size();
    let mut pos = from;
    while pos + 1 < total && pos - from < (256 << 20) {
        let chunk = buf.read_slice(pos, 64 * 1024 + 1);
        if chunk.len() < 2 {
            return None;
        }
        for i in 0..chunk.len() - 1 {
            if chunk[i] == 0xFF && !matches!(chunk[i + 1], 0x00 | 0xFF | 0xD0..=0xD7) {
                return Some(pos + i as u64);
            }
        }
        pos += chunk.len() as u64 - 1;
    }
    None
}

fn jpeg_size(buf: &ChunkedBuffer, off: u64) -> Option<u64> {
    let total = buf.total_size();
    let mut p = off + 2;
    for _ in 0..4096 {
        let hdr = buf.read_slice(p, 4);
        if hdr.len() < 2 || hdr[0] != 0xFF {
            return None;
        }
        match hdr[1] {
            0xD9 => return Some(p + 2 - off),
            0x01 | 0xD0..=0xD8 => p += 2,
            marker => {
                let len = u64::from(u16::from_be_bytes([*hdr.get(2)?, *hdr.get(3)?]));
                if len < 2 {
                    return None;
                }
                p += 2 + len;
                if marker == 0xDA {
                    p = jpeg_next_marker(buf, p)?;
                }
            }
        }
        if p >= total {
            return None;
        }
    }
    None
}

fn gif_skip_sub_blocks(buf: &ChunkedBuffer, mut p: u64) -> Option<u64> {
    for _ in 0..1_000_000 {
        let n = *buf.read_slice(p, 1).first()?;
        p += 1 + u64::from(n);
        if n == 0 {
            return Some(p);
        }
    }
    None
}

fn gif_size(buf: &ChunkedBuffer, off: u64) -> Option<u64> {
    let head = buf.read_slice(off, 13);
    if head.len() < 13 {
        return None;
    }
    let mut p = off + 13;
    if head[10] & 0x80 != 0 {
        p += 3 << ((head[10] & 7) + 1);
    }
    for _ in 0..1_000_000 {
        match *buf.read_slice(p, 1).first()? {
            0x3B => return Some(p + 1 - off),
            0x21 => p = gif_skip_sub_blocks(buf, p + 2)?,
            0x2C => {
                let desc = buf.read_slice(p + 1, 9);
                if desc.len() < 9 {
                    return None;
                }
                p += 10;
                if desc[8] & 0x80 != 0 {
                    p += 3 << ((desc[8] & 7) + 1);
                }
                p = gif_skip_sub_blocks(buf, p + 1)?;
            }
            _ => return None,
        }
    }
    None
}

fn detect(buf: &ChunkedBuffer, head: &[u8], off: u64) -> Option<(&'static str, &'static str, u64)> {
    let total = buf.total_size();
    if head.starts_with(b"\x89PNG\r\n\x1A\n") {
        return png_size(buf, off).map(|s| ("PNG image", "png", s));
    }
    if head.len() >= 4 && head.starts_with(b"\xFF\xD8\xFF") && head[3] >= 0xC0 {
        return jpeg_size(buf, off).map(|s| ("JPEG image", "jpg", s));
    }
    if head.starts_with(b"PK\x03\x04") {
        let eocd = crate::document::find_next(buf, b"PK\x05\x06", off + 4)?;
        let tail = buf.read_slice(eocd, 22);
        let comment = u64::from(u16::from_le_bytes([*tail.get(20)?, *tail.get(21)?]));
        let end = eocd + 22 + comment;
        return (end <= total).then_some(("ZIP archive", "zip", end - off));
    }
    if head.starts_with(b"%PDF-") {
        let eof = crate::document::find_next(buf, b"%%EOF", off + 5)?;
        let mut end = eof + 5;
        let tail = buf.read_slice(end, 2);
        if tail.starts_with(b"\r\n") {
            end += 2;
        } else if tail.first() == Some(&b'\n') || tail.first() == Some(&b'\r') {
            end += 1;
        }
        return Some(("PDF document", "pdf", end - off));
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return gif_size(buf, off).map(|s| ("GIF image", "gif", s));
    }
    if head.starts_with(b"BM") && head.len() >= 26 {
        let size = le32(head, 2)?;
        let pixels = le32(head, 10)?;
        let dib = le32(head, 14)?;
        if (26..=(1 << 30)).contains(&size)
            && off + size <= total
            && le32(head, 6)? == 0
            && pixels < size
            && [12, 40, 52, 56, 64, 108, 124].contains(&dib)
        {
            return Some(("BMP image", "bmp", size));
        }
        return None;
    }
    if head.starts_with(b"SQLite format 3\0") && head.len() >= 32 {
        let raw = u64::from(u16::from_be_bytes([head[16], head[17]]));
        let page = if raw == 1 { 65536 } else { raw };
        let pages = be32(head, 28)?;
        if (512..=65536).contains(&page) && page.is_power_of_two() && pages > 0 {
            let size = page * pages;
            if off + size <= total {
                return Some(("SQLite database", "sqlite", size));
            }
        }
        return None;
    }
    if head.starts_with(b"RIFF") && head.len() >= 12 {
        let size = le32(head, 4)? + 8;
        let (kind, ext) = match &head[8..12] {
            b"WAVE" => ("WAV audio", "wav"),
            b"AVI " => ("AVI video", "avi"),
            b"WEBP" => ("WebP image", "webp"),
            _ => return None,
        };
        return (off + size <= total).then_some((kind, ext, size));
    }
    None
}

/// Find whole files by signature (PNG, JPEG, GIF, BMP, ZIP, PDF, SQLite,
/// WAV, AVI, WebP). Each hit has a verified size, so it can be exported.
/// Scanning continues after the end of each hit.
pub fn carve(buffer: &ChunkedBuffer, limit: usize) -> Vec<CarveHit> {
    carve_ctl(buffer, limit, &Control::new())
}

pub fn carve_ctl(buffer: &ChunkedBuffer, limit: usize, ctl: &Control) -> Vec<CarveHit> {
    const LOOK: usize = 64;
    let total = buffer.total_size();
    let mut hits = Vec::new();
    let mut pos = 0u64;
    let mut skip = 0u64;
    while pos < total && hits.len() < limit && !ctl.cancelled() {
        let window = buffer.read_slice(pos, CHUNK + LOOK);
        let scan_end = window.len().min(CHUNK);
        let mut i = 0usize;
        while i < scan_end && hits.len() < limit {
            let off = pos + i as u64;
            if off < skip {
                i = ((skip - pos) as usize).min(scan_end);
                continue;
            }
            let first = window[i];
            if matches!(first, 0x89 | 0xFF | b'P' | b'%' | b'G' | b'B' | b'S' | b'R') {
                if let Some((kind, ext, size)) = detect(buffer, &window[i..], off) {
                    if size > 0 {
                        hits.push(CarveHit {
                            offset: off,
                            size,
                            kind,
                            ext,
                        });
                        skip = off + size;
                    }
                }
            }
            i += 1;
        }
        pos += CHUNK as u64;
        ctl.report(pos.min(total), total);
    }
    hits
}

/// Ranges `(offset, length)` where the buffer differs from the file at
/// `other_path`, including any extra bytes when the sizes differ.
pub fn diff_with_file(
    buffer: &ChunkedBuffer,
    other_path: &str,
    max_ranges: usize,
) -> Result<Vec<(u64, u64)>, String> {
    diff_with_file_ctl(buffer, other_path, max_ranges, &Control::new())
}

pub fn diff_with_file_ctl(
    buffer: &ChunkedBuffer,
    other_path: &str,
    max_ranges: usize,
    ctl: &Control,
) -> Result<Vec<(u64, u64)>, String> {
    let mut other = ChunkedBuffer::new();
    other.open(other_path)?;
    let (a_len, b_len) = (buffer.total_size(), other.total_size());
    let common = a_len.min(b_len);
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut open: Option<(u64, u64)> = None;
    let mut pos = 0u64;

    'outer: while pos < common && !ctl.cancelled() {
        let n = (common - pos).min(CHUNK as u64) as usize;
        let a = buffer.read_slice(pos, n);
        let b = other.read_slice(pos, n);
        if a.len() != b.len() || a.is_empty() {
            break;
        }
        for (i, (x, y)) in a.iter().zip(&b).enumerate() {
            let o = pos + i as u64;
            if x != y {
                if let Some((_, end)) = open.as_mut() {
                    if *end == o {
                        *end = o + 1;
                        continue;
                    }
                }
                if let Some((s, e)) = open.take() {
                    ranges.push((s, e - s));
                    if ranges.len() >= max_ranges {
                        break 'outer;
                    }
                }
                open = Some((o, o + 1));
            }
        }
        pos += a.len() as u64;
        ctl.report(pos, common);
    }
    if let Some((s, e)) = open.take() {
        if ranges.len() < max_ranges {
            ranges.push((s, e - s));
        }
    }
    if a_len != b_len && ranges.len() < max_ranges {
        ranges.push((common, a_len.max(b_len) - common));
    }
    Ok(ranges)
}

// ------------------------------------------------------------------ patches

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchFormat {
    Ips,
    Bps,
    Json,
}

fn crc32_of(buffer: &ChunkedBuffer) -> u32 {
    let table = crc32_table();
    let mut crc = 0xFFFF_FFFFu32;
    let mut pos = 0u64;
    while pos < buffer.total_size() {
        let data = buffer.read_slice(pos, CHUNK);
        if data.is_empty() {
            break;
        }
        for &b in &data {
            crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
        }
        pos += data.len() as u64;
    }
    !crc
}

fn bps_varint(out: &mut Vec<u8>, mut n: u64) {
    loop {
        let x = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            out.push(0x80 | x);
            break;
        }
        out.push(x);
        n -= 1;
    }
}

fn read_range(buffer: &ChunkedBuffer, offset: u64, len: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len.min(1 << 24) as usize);
    while (out.len() as u64) < len {
        let want = (len - out.len() as u64).min(CHUNK as u64) as usize;
        let chunk = buffer.read_slice(offset + out.len() as u64, want);
        if chunk.is_empty() {
            break;
        }
        out.extend(chunk);
    }
    out
}

/// Build a patch that turns the file at `original_path` into the current
/// contents of `current`. The changed regions come from a byte-by-byte
/// comparison, so an insertion in the middle patches everything after it.
pub fn create_patch(
    current: &ChunkedBuffer,
    original_path: &str,
    format: PatchFormat,
) -> Result<Vec<u8>, String> {
    let mut original = ChunkedBuffer::new();
    original.open(original_path)?;
    let (src_len, dst_len) = (original.total_size(), current.total_size());

    let mut hunks: Vec<(u64, Vec<u8>)> = Vec::new();
    for (offset, len) in diff_with_file(current, original_path, 1_000_000)? {
        if offset >= dst_len {
            continue;
        }
        let len = len.min(dst_len - offset);
        hunks.push((offset, read_range(current, offset, len)));
    }

    match format {
        PatchFormat::Ips => {
            let mut out = b"PATCH".to_vec();
            for (offset, data) in hunks {
                let mut off = offset;
                let mut data = data;
                if off == 0x45_4F_46 {
                    off -= 1;
                    data.insert(0, current.byte(off).unwrap_or(0));
                }
                for (i, piece) in data.chunks(0xFFFF).enumerate() {
                    let at = off + (i * 0xFFFF) as u64;
                    if at > 0xFF_FFFF {
                        return Err(
                            "IPS cannot address offsets above 16 MiB; use BPS instead".to_string()
                        );
                    }
                    out.extend_from_slice(&(at as u32).to_be_bytes()[1..]);
                    if piece.len() >= 8 && piece.iter().all(|&b| b == piece[0]) {
                        out.extend_from_slice(&[0, 0]);
                        out.extend_from_slice(&(piece.len() as u16).to_be_bytes());
                        out.push(piece[0]);
                    } else {
                        out.extend_from_slice(&(piece.len() as u16).to_be_bytes());
                        out.extend_from_slice(piece);
                    }
                }
            }
            out.extend_from_slice(b"EOF");
            if dst_len < src_len {
                if dst_len > 0xFF_FFFF {
                    return Err(
                        "IPS cannot address offsets above 16 MiB; use BPS instead".to_string()
                    );
                }
                out.extend_from_slice(&(dst_len as u32).to_be_bytes()[1..]);
            }
            Ok(out)
        }
        PatchFormat::Bps => {
            let mut out = b"BPS1".to_vec();
            bps_varint(&mut out, src_len);
            bps_varint(&mut out, dst_len);
            bps_varint(&mut out, 0);
            let mut cursor = 0u64;
            for (offset, data) in &hunks {
                if *offset > cursor {
                    bps_varint(&mut out, (offset - cursor - 1) << 2);
                }
                bps_varint(&mut out, ((data.len() as u64 - 1) << 2) | 1);
                out.extend_from_slice(data);
                cursor = offset + data.len() as u64;
            }
            if cursor < dst_len {
                bps_varint(&mut out, (dst_len - cursor - 1) << 2);
            }
            out.extend_from_slice(&crc32_of(&original).to_le_bytes());
            out.extend_from_slice(&crc32_of(current).to_le_bytes());
            let table = crc32_table();
            let mut crc = 0xFFFF_FFFFu32;
            for &b in &out {
                crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
            }
            out.extend_from_slice(&(!crc).to_le_bytes());
            Ok(out)
        }
        PatchFormat::Json => {
            let mut text = format!(
                "{{\n  \"format\": \"hexbridge-patch-1\",\n  \"source_size\": {src_len},\n  \"target_size\": {dst_len},\n  \"hunks\": ["
            );
            for (i, (offset, data)) in hunks.iter().enumerate() {
                let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
                text.push_str(&format!(
                    "{}\n    {{ \"offset\": {offset}, \"hex\": \"{hex}\" }}",
                    if i == 0 { "" } else { "," }
                ));
            }
            text.push_str(if hunks.is_empty() {
                "]\n}\n"
            } else {
                "\n  ]\n}\n"
            });
            Ok(text.into_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;

    fn buf_of(t: &TempFile) -> ChunkedBuffer {
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        b
    }

    fn hashes(data: &[u8]) -> Vec<(&'static str, String)> {
        let t = TempFile::with_bytes("h.bin", data);
        let b = buf_of(&t);
        hash_range(&b, 0, data.len() as u64)
    }

    fn get<'a>(h: &'a [(&'static str, String)], name: &str) -> &'a str {
        &h.iter().find(|(n, _)| *n == name).unwrap().1
    }

    #[test]
    fn hashes_of_empty_input() {
        let h = hashes(b"");
        assert_eq!(get(&h, "MD5"), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(get(&h, "SHA-1"), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            get(&h, "SHA-256"),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            get(&h, "SHA-512"),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(get(&h, "CRC-32"), "00000000");
    }

    #[test]
    fn hashes_of_abc() {
        let h = hashes(b"abc");
        assert_eq!(get(&h, "MD5"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(get(&h, "SHA-1"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            get(&h, "SHA-256"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            get(&h, "SHA-512"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(get(&hashes(b"123456789"), "CRC-32"), "cbf43926");
    }

    #[test]
    fn hashes_of_multi_block_input() {
        let h = hashes(&[b'a'; 1000]);
        assert_eq!(get(&h, "MD5"), "cabe45dcc9ae5b66ba86600cca6b8ba8");
        assert_eq!(get(&h, "SHA-1"), "291e9a6c66994949b57ba5e650361e98fc36b1ba");
        assert_eq!(
            get(&h, "SHA-256"),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
        assert_eq!(
            get(&h, "SHA-512"),
            "67ba5535a46e3f86dbfbed8cbbaf0125c76ed549ff8b0b9e03e0c88cf90fa634fa7b12b47d77b694de488ace8d9a65967dc96df599727d3292a8d9d447709c97"
        );
    }

    #[test]
    fn hashes_across_read_chunks() {
        let data: Vec<u8> = (0..3 * 1024 * 1024 + 17)
            .map(|i: usize| (i * 7 + 3) as u8)
            .collect();
        let h = hashes(&data);
        assert_eq!(get(&h, "MD5"), "a9a3d18cac8c95d4bdeae2d821be2e00");
        assert_eq!(get(&h, "SHA-1"), "61889c7cfef045a8caf53e696db34a5054f2f168");
        assert_eq!(
            get(&h, "SHA-256"),
            "af0420698203db612d2363019e5daab6c288a059aad9a9ee0270be2cd0f5bd4d"
        );
        assert_eq!(
            get(&h, "SHA-512"),
            "e77e7faa32f0410634ecb91445140958bf0a5c33d254b6a0b5048fdcc473d2728a865d10b9f5cf259f8c08ce1b26fe03ce32675cc8133a879d32e035e53d7542"
        );
        assert_eq!(get(&h, "CRC-32"), "597646bb");
    }

    #[test]
    fn entropy_extremes() {
        assert_eq!(entropy_of(&[]), 0.0);
        assert_eq!(entropy_of(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy_of(&all) - 8.0).abs() < 1e-9);
        let two = [0u8, 1].repeat(50);
        assert!((entropy_of(&two) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn entropy_blocks_and_histogram() {
        let mut data = vec![0u8; 512];
        data.extend((0..=255u8).cycle().take(512));
        let t = TempFile::with_bytes("e.bin", &data);
        let b = buf_of(&t);
        let blocks = entropy_blocks(&b, 2);
        assert_eq!(blocks.len(), 2);
        assert!(blocks[0] < 0.01 && blocks[1] > 7.9);
        assert_eq!(entropy_blocks(&b, 5000).len(), 1024);
        let hist = histogram(&b, 0, 1024);
        assert_eq!(hist[0], 512 + 2);
        assert_eq!(hist[255], 2);
        assert_eq!(hist.iter().sum::<u64>(), 1024);
    }

    #[test]
    fn classifies_indicators() {
        assert_eq!(
            classify("GET https://evil.example.com/a.php HTTP/1.1"),
            "URL"
        );
        assert_eq!(classify("contact bob@example.org please"), "Email");
        assert_eq!(classify("connect 192.168.0.1 now"), "IPv4");
        assert_eq!(classify("999.1.1.1"), "");
        assert_eq!(classify("HKEY_LOCAL_MACHINE\\SOFTWARE\\Run"), "Registry");
        assert_eq!(classify("C:\\Windows\\System32\\cmd.exe"), "Path");
        assert_eq!(classify("/usr/bin/env"), "Path");
        assert_eq!(classify("update.badsite.ru"), "Domain");
        assert_eq!(classify("readme.txt"), "");
        assert_eq!(classify("version 1.2.3"), "");
        assert_eq!(classify("hello world"), "");
    }

    #[test]
    fn extracts_ascii_and_utf16_strings() {
        let mut data = vec![0u8, 1, 2];
        data.extend(b"hello world");
        data.extend([0, 0xFF]);
        for c in "wide text".bytes() {
            data.extend([c, 0]);
        }
        data.extend([0xFF, b'a', b'b', 0]);
        data.extend(b"http://x.io/p");
        let t = TempFile::with_bytes("s.bin", &data);
        let b = buf_of(&t);

        let hits = extract_strings(&b, 4, true, 100);
        let ascii: Vec<_> = hits.iter().filter(|h| !h.wide).collect();
        let wide: Vec<_> = hits.iter().filter(|h| h.wide).collect();
        assert_eq!(ascii[0].text, "hello world");
        assert_eq!(ascii[0].offset, 3);
        assert_eq!(wide.len(), 1);
        assert_eq!(wide[0].text, "wide text");
        assert_eq!(wide[0].offset, 16);
        assert_eq!(wide[0].byte_len, 18);
        assert_eq!(ascii.last().unwrap().kind, "URL");
        assert!(extract_strings(&b, 4, false, 100).iter().all(|h| !h.wide));
        assert_eq!(extract_strings(&b, 4, true, 1).len(), 1);
    }

    fn png_bytes() -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1A\n".to_vec();
        png.extend(13u32.to_be_bytes());
        png.extend(b"IHDR");
        png.extend([0; 13]);
        png.extend([0; 4]);
        png.extend(0u32.to_be_bytes());
        png.extend(b"IEND");
        png.extend([0xAE, 0x42, 0x60, 0x82]);
        png
    }

    fn zip_bytes() -> Vec<u8> {
        let mut z = b"PK\x03\x04".to_vec();
        z.extend([0; 26]);
        z.extend(b"PK\x05\x06");
        z.extend([0; 16]);
        z.extend(3u16.to_le_bytes());
        z.extend(b"abc");
        z
    }

    #[test]
    fn carves_embedded_files() {
        let png = png_bytes();
        let zip = zip_bytes();
        let mut gif = b"GIF89a".to_vec();
        gif.extend([1, 0, 1, 0, 0, 0, 0]);
        gif.extend([0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 1, 0x44, 0]);
        gif.push(0x3B);

        let mut data = vec![0x11u8; 100];
        let png_off = data.len() as u64;
        data.extend(&png);
        data.extend([0x22; 50]);
        let zip_off = data.len() as u64;
        data.extend(&zip);
        data.extend([0x33; 7]);
        let gif_off = data.len() as u64;
        data.extend(&gif);
        data.extend([0x44; 20]);

        let t = TempFile::with_bytes("c.bin", &data);
        let b = buf_of(&t);
        let hits = carve(&b, 100);
        assert_eq!(hits.len(), 3, "{hits:?}");
        assert_eq!(
            (hits[0].offset, hits[0].size, hits[0].ext),
            (png_off, png.len() as u64, "png")
        );
        assert_eq!(
            (hits[1].offset, hits[1].size, hits[1].ext),
            (zip_off, zip.len() as u64, "zip")
        );
        assert_eq!(
            (hits[2].offset, hits[2].size, hits[2].ext),
            (gif_off, gif.len() as u64, "gif")
        );
    }

    #[test]
    fn carves_jpeg_and_sqlite_and_bmp() {
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 0xAA, 0xBB];
        jpg.extend([0xFF, 0xDA, 0, 4, 1, 2]);
        jpg.extend([0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        jpg.extend([0xFF, 0xD9]);

        let mut db = vec![0u8; 1024];
        db[..16].copy_from_slice(b"SQLite format 3\0");
        db[16..18].copy_from_slice(&512u16.to_be_bytes());
        db[28..32].copy_from_slice(&2u32.to_be_bytes());

        let mut bmp = vec![0u8; 60];
        bmp[..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&60u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());

        let mut data = vec![0u8; 10];
        let j = data.len() as u64;
        data.extend(&jpg);
        data.extend([0; 5]);
        let s = data.len() as u64;
        data.extend(&db);
        let m = data.len() as u64;
        data.extend(&bmp);
        data.extend([0; 9]);

        let t = TempFile::with_bytes("c2.bin", &data);
        let b = buf_of(&t);
        let hits = carve(&b, 100);
        let find = |ext: &str| {
            hits.iter()
                .find(|h| h.ext == ext)
                .unwrap_or_else(|| panic!("{ext}: {hits:?}"))
        };
        assert_eq!(
            (find("jpg").offset, find("jpg").size),
            (j, jpg.len() as u64)
        );
        assert_eq!((find("sqlite").offset, find("sqlite").size), (s, 1024));
        assert_eq!((find("bmp").offset, find("bmp").size), (m, 60));
    }

    #[test]
    fn truncated_files_are_not_carved() {
        let mut png = png_bytes();
        png.truncate(png.len() - 6);
        let t = TempFile::with_bytes("t.bin", &png);
        assert!(carve(&buf_of(&t), 10).is_empty());
    }

    #[test]
    fn diff_reports_changed_and_extra_ranges() {
        let a = TempFile::with_bytes("a.bin", &[1, 2, 3, 4, 5, 6, 7, 8]);
        let b = TempFile::with_bytes("b.bin", &[1, 9, 9, 4, 5, 6, 0, 8, 10, 11]);
        let buf = buf_of(&a);
        let d = diff_with_file(&buf, b.path_str(), 100).unwrap();
        assert_eq!(d, vec![(1, 2), (6, 1), (8, 2)]);
        let limited = diff_with_file(&buf, b.path_str(), 1).unwrap();
        assert_eq!(limited, vec![(1, 2)]);
        let same = diff_with_file(&buf, a.path_str(), 10).unwrap();
        assert!(same.is_empty());
        assert!(diff_with_file(&buf, "/nonexistent/file", 10).is_err());
    }
}

#[cfg(test)]
mod patch_tests {
    use super::*;
    use crate::document::Document;
    use crate::test_util::TempFile;

    fn apply_ips(source: &[u8], patch: &[u8]) -> Vec<u8> {
        assert!(patch.starts_with(b"PATCH"));
        let mut out = source.to_vec();
        let mut p = 5;
        loop {
            if &patch[p..p + 3] == b"EOF" {
                if patch.len() >= p + 6 {
                    let n =
                        u32::from_be_bytes([0, patch[p + 3], patch[p + 4], patch[p + 5]]) as usize;
                    out.truncate(n);
                }
                return out;
            }
            let off = u32::from_be_bytes([0, patch[p], patch[p + 1], patch[p + 2]]) as usize;
            let size = u16::from_be_bytes([patch[p + 3], patch[p + 4]]) as usize;
            p += 5;
            let data: Vec<u8> = if size == 0 {
                let n = u16::from_be_bytes([patch[p], patch[p + 1]]) as usize;
                let b = patch[p + 2];
                p += 3;
                vec![b; n]
            } else {
                p += size;
                patch[p - size..p].to_vec()
            };
            if out.len() < off + data.len() {
                out.resize(off + data.len(), 0);
            }
            out[off..off + data.len()].copy_from_slice(&data);
        }
    }

    fn read_varint(p: &[u8], pos: &mut usize) -> u64 {
        let (mut data, mut shift) = (0u64, 1u64);
        loop {
            let x = p[*pos];
            *pos += 1;
            data += u64::from(x & 0x7F) * shift;
            if x & 0x80 != 0 {
                return data;
            }
            shift <<= 7;
            data += shift;
        }
    }

    fn apply_bps(source: &[u8], patch: &[u8]) -> Vec<u8> {
        assert!(patch.starts_with(b"BPS1"));
        let mut pos = 4;
        assert_eq!(read_varint(patch, &mut pos), source.len() as u64);
        let target_len = read_varint(patch, &mut pos) as usize;
        let meta = read_varint(patch, &mut pos) as usize;
        pos += meta;
        let end = patch.len() - 12;
        let mut out = Vec::new();
        while pos < end {
            let word = read_varint(patch, &mut pos);
            let len = (word >> 2) as usize + 1;
            match word & 3 {
                0 => out.extend_from_slice(&source[out.len()..out.len() + len]),
                1 => {
                    out.extend_from_slice(&patch[pos..pos + len]);
                    pos += len;
                }
                _ => panic!("unexpected action"),
            }
        }
        assert_eq!(out.len(), target_len);
        let tail = &patch[end..];
        let crc = |d: &[u8]| {
            let t = crc32_table();
            let mut c = 0xFFFF_FFFFu32;
            for &b in d {
                c = t[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
            }
            !c
        };
        assert_eq!(
            u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]),
            crc(source)
        );
        assert_eq!(
            u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]),
            crc(&out)
        );
        assert_eq!(
            u32::from_le_bytes([tail[8], tail[9], tail[10], tail[11]]),
            crc(&patch[..end + 8])
        );
        out
    }

    fn scenario(edit: impl FnOnce(&mut Document)) {
        let original: Vec<u8> = (0..200u32).map(|i| (i * 7 % 251) as u8).collect();
        let t = TempFile::with_bytes("p.bin", &original);
        let mut doc = Document::new();
        doc.open(t.path_str()).unwrap();
        edit(&mut doc);
        let target = doc.buffer().read_slice(0, 1000);
        for format in [PatchFormat::Ips, PatchFormat::Bps] {
            let patch = create_patch(doc.buffer(), t.path_str(), format).unwrap();
            let result = match format {
                PatchFormat::Ips => apply_ips(&original, &patch),
                _ => apply_bps(&original, &patch),
            };
            assert_eq!(result, target, "{format:?}");
        }
    }

    #[test]
    fn patches_reproduce_overwrites() {
        scenario(|d| {
            d.overwrite(10, &[1, 2, 3]).unwrap();
            d.write_byte(150, 0xEE).unwrap();
        });
    }

    #[test]
    fn patches_reproduce_inserts_and_deletes() {
        scenario(|d| {
            d.insert(50, &[9, 9, 9, 9]).unwrap();
        });
        scenario(|d| {
            d.delete(20, 30).unwrap();
        });
        scenario(|d| {
            d.insert(200, b"tail").unwrap();
        });
    }

    #[test]
    fn patches_reproduce_fills_and_noops() {
        scenario(|d| {
            d.fill(0, 100, 0).unwrap();
        });
        scenario(|_| {});
        scenario(|d| {
            d.delete(0, 200).unwrap();
        });
    }

    #[test]
    fn json_patch_lists_hunks() {
        let t = TempFile::with_bytes("j.bin", &[1, 2, 3, 4]);
        let mut doc = Document::new();
        doc.open(t.path_str()).unwrap();
        doc.write_byte(1, 0xAB).unwrap();
        let json =
            String::from_utf8(create_patch(doc.buffer(), t.path_str(), PatchFormat::Json).unwrap())
                .unwrap();
        assert!(json.contains("\"offset\": 1, \"hex\": \"ab\""));
        assert!(json.contains("\"target_size\": 4"));
    }
}
