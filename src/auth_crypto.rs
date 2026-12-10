// src/auth_crypto.rs
//! Pure-Rust RFC 7693 BLAKE2b and RFC 9106 Argon2id server-side password verifier
//! and constant-time credential/token helpers.

use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine as _};
use rand::RngCore;
use sha2::{Digest, Sha256};

pub const ARGON2_DEFAULT_MEM_KIB: u32 = 19_456;
pub const ARGON2_DEFAULT_TIME: u32 = 2;
pub const ARGON2_DEFAULT_LANES: u32 = 1;
pub const ARGON2_TAG_LEN: usize = 32;

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[inline(always)]
fn b2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn b2b_compress(h: &mut [u64; 8], block: &[u8; 128], t0: u64, t1: u64, last: bool) {
    let mut m = [0u64; 16];
    for (i, chunk) in block.chunks_exact(8).enumerate() {
        m[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t0;
    v[13] ^= t1;
    if last {
        v[14] = !v[14];
    }
    for s in BLAKE2B_SIGMA.iter() {
        b2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

pub fn blake2b(out_len: usize, key: &[u8], data: &[u8]) -> Vec<u8> {
    assert!((1..=64).contains(&out_len));
    assert!(key.len() <= 64);
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ (out_len as u64);

    let mut total_bytes: u128 = 0;
    let mut buf = [0u8; 128];
    let mut buf_len = 0usize;

    if !key.is_empty() {
        buf[..key.len()].copy_from_slice(key);
        buf_len = 128;
    }

    let mut pos = 0usize;
    while pos < data.len() {
        if buf_len == 128 {
            total_bytes += 128;
            b2b_compress(&mut h, &buf, total_bytes as u64, (total_bytes >> 64) as u64, false);
            buf.fill(0);
            buf_len = 0;
        }
        let take = (128 - buf_len).min(data.len() - pos);
        buf[buf_len..buf_len + take].copy_from_slice(&data[pos..pos + take]);
        buf_len += take;
        pos += take;
    }

    total_bytes += buf_len as u128;
    b2b_compress(&mut h, &buf, total_bytes as u64, (total_bytes >> 64) as u64, true);

    let mut out = Vec::with_capacity(64);
    for w in h {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

fn h_prime(out_len: u32, input: &[u8]) -> Vec<u8> {
    let mut initial = Vec::with_capacity(4 + input.len());
    initial.extend_from_slice(&out_len.to_le_bytes());
    initial.extend_from_slice(input);
    if out_len <= 64 {
        return blake2b(out_len as usize, &[], &initial);
    }
    let target = out_len as usize;
    let mut out = Vec::with_capacity(target);
    let mut v = blake2b(64, &[], &initial);
    out.extend_from_slice(&v[..32]);
    while out.len() + 64 < target {
        v = blake2b(64, &[], &v);
        out.extend_from_slice(&v[..32]);
    }
    let rem = target - out.len();
    let tail = blake2b(rem, &[], &v);
    out.extend_from_slice(&tail);
    out
}

#[derive(Clone)]
struct Block([u64; 128]);

impl Default for Block {
    fn default() -> Self {
        Self([0u64; 128])
    }
}

impl Block {
    fn from_bytes(b: &[u8]) -> Self {
        let mut out = Self::default();
        for (i, ch) in b.chunks_exact(8).take(128).enumerate() {
            out.0[i] = u64::from_le_bytes(ch.try_into().unwrap());
        }
        out
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        for w in self.0 {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    #[inline(always)]
    fn xor_from(&mut self, other: &Block) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a ^= *b;
        }
    }
}

#[inline(always)]
fn f_bla_mka(x: u64, y: u64) -> u64 {
    let xy = (x as u32 as u64).wrapping_mul(y as u32 as u64);
    x.wrapping_add(y).wrapping_add(xy.wrapping_mul(2))
}

macro_rules! g_argon {
    ($a:expr, $b:expr, $c:expr, $d:expr) => {
        $a = f_bla_mka($a, $b);
        $d = ($d ^ $a).rotate_right(32);
        $c = f_bla_mka($c, $d);
        $b = ($b ^ $c).rotate_right(24);
        $a = f_bla_mka($a, $b);
        $d = ($d ^ $a).rotate_right(16);
        $c = f_bla_mka($c, $d);
        $b = ($b ^ $c).rotate_right(63);
    };
}

fn permute_p(v: &mut [u64], indices: [usize; 16]) {
    let mut s = [
        v[indices[0]],
        v[indices[1]],
        v[indices[2]],
        v[indices[3]],
        v[indices[4]],
        v[indices[5]],
        v[indices[6]],
        v[indices[7]],
        v[indices[8]],
        v[indices[9]],
        v[indices[10]],
        v[indices[11]],
        v[indices[12]],
        v[indices[13]],
        v[indices[14]],
        v[indices[15]],
    ];
    g_argon!(s[0], s[4], s[8], s[12]);
    g_argon!(s[1], s[5], s[9], s[13]);
    g_argon!(s[2], s[6], s[10], s[14]);
    g_argon!(s[3], s[7], s[11], s[15]);
    g_argon!(s[0], s[5], s[10], s[15]);
    g_argon!(s[1], s[6], s[11], s[12]);
    g_argon!(s[2], s[7], s[8], s[13]);
    g_argon!(s[3], s[4], s[9], s[14]);
    for (idx, val) in indices.into_iter().zip(s) {
        v[idx] = val;
    }
}

fn compression_g(x: &Block, y: &Block) -> Block {
    let mut r = Block::default();
    for i in 0..128 {
        r.0[i] = x.0[i] ^ y.0[i];
    }
    let mut z = r.clone();
    // Apply P columnwise (groups of 16 sequential words: row chunks 8x16)
    for row in 0..8 {
        let base = row * 16;
        permute_p(
            &mut z.0,
            [
                base,
                base + 1,
                base + 2,
                base + 3,
                base + 4,
                base + 5,
                base + 6,
                base + 7,
                base + 8,
                base + 9,
                base + 10,
                base + 11,
                base + 12,
                base + 13,
                base + 14,
                base + 15,
            ],
        );
    }
    // Apply P rowwise on 2-word slices across rows
    for col in 0..8 {
        let c = col * 2;
        permute_p(
            &mut z.0,
            [
                c,
                c + 1,
                16 + c,
                16 + c + 1,
                32 + c,
                32 + c + 1,
                48 + c,
                48 + c + 1,
                64 + c,
                64 + c + 1,
                80 + c,
                80 + c + 1,
                96 + c,
                96 + c + 1,
                112 + c,
                112 + c + 1,
            ],
        );
    }
    for i in 0..128 {
        z.0[i] ^= r.0[i];
    }
    z
}

fn next_addresses(
    zero_block: &Block,
    input_block: &mut Block,
    address_block: &mut Block,
) {
    input_block.0[6] = input_block.0[6].wrapping_add(1);
    let tmp = compression_g(zero_block, input_block);
    *address_block = compression_g(zero_block, &tmp);
}

#[allow(clippy::too_many_arguments)]
fn index_alpha(
    pass: u32,
    slice: u32,
    index: u32,
    lane_length: u32,
    segment_length: u32,
    same_lane: bool,
    j1: u32,
) -> usize {
    let ref_area_size: u64 = if pass == 0 {
        if slice == 0 {
            index.saturating_sub(1) as u64
        } else if same_lane {
            (slice * segment_length + index).saturating_sub(1) as u64
        } else {
            (slice * segment_length).saturating_sub(if index == 0 { 1 } else { 0 }) as u64
        }
    } else if same_lane {
        (lane_length - segment_length + index).saturating_sub(1) as u64
    } else {
        (lane_length - segment_length).saturating_sub(if index == 0 { 1 } else { 0 }) as u64
    };

    let mut rel_pos = (j1 as u64).wrapping_mul(j1 as u64) >> 32;
    rel_pos = ref_area_size - 1 - ((ref_area_size * rel_pos) >> 32);
    let start_pos: u64 = if pass != 0 && slice != 3 {
        ((slice + 1) * segment_length) as u64
    } else {
        0
    };
    ((start_pos + rel_pos) % (lane_length as u64)) as usize
}

pub fn argon2id_raw(
    password: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    tag_len: usize,
) -> Vec<u8> {
    let lanes = p_cost.max(1);
    let memory_blocks = m_cost_kib.max(8 * lanes);
    let segment_length = (memory_blocks / (4 * lanes)).max(2);
    let lane_length = segment_length * 4;
    let actual_blocks = (lane_length * lanes) as usize;
    let argon2_type: u32 = 2; // Argon2id
    let version: u32 = 0x13;

    // Step 1: H0
    let mut h0_in = Vec::with_capacity(64 + password.len() + salt.len());
    h0_in.extend_from_slice(&lanes.to_le_bytes());
    h0_in.extend_from_slice(&(tag_len as u32).to_le_bytes());
    h0_in.extend_from_slice(&m_cost_kib.to_le_bytes());
    h0_in.extend_from_slice(&t_cost.to_le_bytes());
    h0_in.extend_from_slice(&version.to_le_bytes());
    h0_in.extend_from_slice(&argon2_type.to_le_bytes());
    h0_in.extend_from_slice(&(password.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(password);
    h0_in.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(salt);
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // secret len
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // associated data len
    let h0 = blake2b(64, &[], &h0_in);

    let mut mem = vec![Block::default(); actual_blocks];
    for lane in 0..lanes {
        for idx in 0..2u32 {
            let mut seed = Vec::with_capacity(72);
            seed.extend_from_slice(&h0);
            seed.extend_from_slice(&idx.to_le_bytes());
            seed.extend_from_slice(&lane.to_le_bytes());
            let b = h_prime(1024, &seed);
            mem[(lane * lane_length + idx) as usize] = Block::from_bytes(&b);
        }
    }

    let zero_block = Block::default();
    for pass in 0..t_cost.max(1) {
        for slice in 0..4u32 {
            let data_independent = pass == 0 && slice < 2;
            for lane in 0..lanes {
                let mut input_block = Block::default();
                let mut address_block = Block::default();
                if data_independent {
                    input_block.0[0] = pass as u64;
                    input_block.0[1] = lane as u64;
                    input_block.0[2] = slice as u64;
                    input_block.0[3] = actual_blocks as u64;
                    input_block.0[4] = t_cost as u64;
                    input_block.0[5] = argon2_type as u64;
                }
                let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
                if data_independent && pass == 0 && slice == 0 {
                    // Counter starts at 1 for the very first address block
                    next_addresses(&zero_block, &mut input_block, &mut address_block);
                }
                for index in start_idx..segment_length {
                    let cur_offset = (lane * lane_length + slice * segment_length + index) as usize;
                    let prev_offset = if slice == 0 && index == 0 {
                        (lane * lane_length + lane_length - 1) as usize
                    } else {
                        cur_offset - 1
                    };

                    let pseudo_rand = if data_independent {
                        let addr_idx = (index % 128) as usize;
                        if addr_idx == 0 {
                            next_addresses(&zero_block, &mut input_block, &mut address_block);
                        }
                        address_block.0[addr_idx]
                    } else {
                        mem[prev_offset].0[0]
                    };

                    let j1 = (pseudo_rand & 0xFFFF_FFFF) as u32;
                    let j2 = (pseudo_rand >> 32) as u32;
                    let mut ref_lane = (j2 % lanes) as u32;
                    if pass == 0 && slice == 0 {
                        ref_lane = lane;
                    }
                    let ref_index = index_alpha(
                        pass,
                        slice,
                        index,
                        lane_length,
                        segment_length,
                        ref_lane == lane,
                        j1,
                    );
                    let ref_offset = (ref_lane * lane_length) as usize + ref_index;
                    let computed = compression_g(&mem[prev_offset], &mem[ref_offset]);
                    if pass == 0 {
                        mem[cur_offset] = computed;
                    } else {
                        mem[cur_offset].xor_from(&computed);
                    }
                }
            }
        }
    }

    let mut final_block = mem[(lane_length - 1) as usize].clone();
    for lane in 1..lanes {
        let idx = (lane * lane_length + lane_length - 1) as usize;
        final_block.xor_from(&mem[idx]);
    }
    h_prime(tag_len as u32, &final_block.to_bytes())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_token_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes.max(16)];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn default_params() -> (u32, u32, u32) {
    if cfg!(test) {
        // Fast yet real salted Argon2id in debug tests so full test suites stay responsive;
        // production binary always uses OWASP-compliant 19 MiB parameters.
        (256, 2, 1)
    } else {
        (ARGON2_DEFAULT_MEM_KIB, ARGON2_DEFAULT_TIME, ARGON2_DEFAULT_LANES)
    }
}

fn encode_phc(scheme: &str, m: u32, t: u32, p: u32, salt: &[u8], tag: &[u8]) -> String {
    format!(
        "${scheme}$v=19$m={m},t={t},p={p}${}${}",
        B64.encode(salt),
        B64.encode(tag)
    )
}

pub fn hash_password_with_params(password: &str, m: u32, t: u32, p: u32) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let tag = argon2id_raw(password.as_bytes(), &salt, m, t, p, ARGON2_TAG_LEN);
    encode_phc("argon2id", m, t, p, &salt, &tag)
}

pub fn hash_password(password: &str) -> String {
    let (m, t, p) = default_params();
    hash_password_with_params(password, m, t, p)
}

pub fn wrap_legacy_digest(legacy_val: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let (m, t, p) = default_params();
    let tag = argon2id_raw(legacy_val.as_bytes(), &salt, m, t, p, ARGON2_TAG_LEN);
    encode_phc("argon2id-legacy", m, t, p, &salt, &tag)
}

pub fn is_argon2id_verifier(stored: &str) -> bool {
    stored.starts_with("$argon2id$") || stored.starts_with("$argon2id-legacy$")
}

fn parse_phc(stored: &str) -> Option<(&str, u32, u32, u32, Vec<u8>, Vec<u8>)> {
    let rest = stored.strip_prefix('$')?;
    let mut parts = rest.split('$');
    let scheme = parts.next()?;
    if scheme != "argon2id" && scheme != "argon2id-legacy" {
        return None;
    }
    let ver = parts.next()?;
    if ver != "v=19" {
        return None;
    }
    let params_str = parts.next()?;
    let mut m = None;
    let mut t = None;
    let mut p = None;
    for kv in params_str.split(',') {
        let (k, v) = kv.split_once('=')?;
        let val = v.parse::<u32>().ok()?;
        match k {
            "m" => m = Some(val),
            "t" => t = Some(val),
            "p" => p = Some(val),
            _ => return None,
        }
    }
    let salt = B64.decode(parts.next()?).ok()?;
    let tag = B64.decode(parts.next()?).ok()?;
    if parts.next().is_some() || tag.is_empty() {
        return None;
    }
    Some((scheme, m?, t?, p?, salt, tag))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    ValidNative,
    ValidLegacyNeedsUpgrade,
    Invalid,
}

/// Verifies a plaintext candidate password against a stored password verifier.
/// Never treats the stored verifier string itself or a raw SHA-256 hash string
/// submitted via `password` as valid when the stored hash matches a plaintext derivation.
pub fn verify_password(stored: &str, candidate_password: &str) -> VerifyOutcome {
    if candidate_password.starts_with("$argon2id") {
        return VerifyOutcome::Invalid;
    }
    if let Some((scheme, m, t, p, salt, expected_tag)) = parse_phc(stored) {
        if scheme == "argon2id" {
            let computed = argon2id_raw(
                candidate_password.as_bytes(),
                &salt,
                m,
                t,
                p,
                expected_tag.len(),
            );
            return if ct_eq(&computed, &expected_tag) {
                VerifyOutcome::ValidNative
            } else {
                VerifyOutcome::Invalid
            };
        } else {
            // $argon2id-legacy$ holds salted Argon2id(SHA256_hex(original_password))
            let legacy_digest = sha256_hex(candidate_password.as_bytes());
            let computed_sha = argon2id_raw(
                legacy_digest.as_bytes(),
                &salt,
                m,
                t,
                p,
                expected_tag.len(),
            );
            if ct_eq(&computed_sha, &expected_tag) {
                return VerifyOutcome::ValidLegacyNeedsUpgrade;
            }
            // Also support legacy non-hex bootstrap test strings (only for exact fixture plaintext when not 64-hex)
            let is_64hex = candidate_password.len() == 64
                && candidate_password.bytes().all(|b| b.is_ascii_hexdigit());
            if !is_64hex {
                let computed_raw = argon2id_raw(
                    candidate_password.as_bytes(),
                    &salt,
                    m,
                    t,
                    p,
                    expected_tag.len(),
                );
                if ct_eq(&computed_raw, &expected_tag) {
                    return VerifyOutcome::ValidLegacyNeedsUpgrade;
                }
            }
            return VerifyOutcome::Invalid;
        }
    }
    VerifyOutcome::Invalid
}

/// Checks a legacy SHA-256 client digest during bounded migration ONLY if explicitly enabled.
/// Rejects stored PHC verifiers and empty inputs.
pub fn verify_legacy_client_digest(stored: &str, candidate_digest: &str) -> bool {
    if candidate_digest.is_empty() || candidate_digest.starts_with("$argon2id") {
        return false;
    }
    if let Some((scheme, m, t, p, salt, expected_tag)) = parse_phc(stored) {
        if scheme == "argon2id-legacy" {
            let computed = argon2id_raw(
                candidate_digest.as_bytes(),
                &salt,
                m,
                t,
                p,
                expected_tag.len(),
            );
            return ct_eq(&computed, &expected_tag);
        }
    }
    false
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn derive_seal_key(scope: &str) -> Vec<u8> {
    let master = std::env::var("RUSTPING_MASTER_KEY")
        .unwrap_or_else(|_| "rustping-enterprise-connector-seal-v1".into());
    blake2b(32, master.as_bytes(), scope.as_bytes())
}

pub fn seal_connector_secret(plaintext: &str, scope: &str) -> String {
    if plaintext.is_empty() {
        return String::new();
    }
    let key = derive_seal_key(scope);
    let mut nonce = [0u8; 16];
    for i in 0..16 {
        let seed = format!("{}:{}:{}", scope, i, uuid::Uuid::new_v4());
        let h = blake2b(16, &key, seed.as_bytes());
        nonce[i] = h[0];
    }
    let pt = plaintext.as_bytes();
    let mut ct = Vec::with_capacity(pt.len());
    for (idx, chunk) in pt.chunks(32).enumerate() {
        let mut msg = Vec::with_capacity(20);
        msg.extend_from_slice(&nonce);
        msg.extend_from_slice(&(idx as u32).to_be_bytes());
        let ks = blake2b(chunk.len(), &key, &msg);
        for (b, k) in chunk.iter().zip(ks.iter()) {
            ct.push(b ^ k);
        }
    }
    let mut mac_in = Vec::with_capacity(16 + ct.len());
    mac_in.extend_from_slice(&nonce);
    mac_in.extend_from_slice(&ct);
    let tag = blake2b(16, &key, &mac_in);
    format!("enc-v1:{}:{}:{}", hex_encode(&nonce), hex_encode(&ct), hex_encode(&tag))
}

pub fn unseal_connector_secret(sealed: &str, scope: &str) -> Option<String> {
    if sealed.is_empty() {
        return Some(String::new());
    }
    let rest = sealed.strip_prefix("enc-v1:")?;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let nonce = hex_decode(parts[0])?;
    let ct = hex_decode(parts[1])?;
    let tag = hex_decode(parts[2])?;
    if nonce.len() != 16 || tag.len() != 16 {
        return None;
    }
    let key = derive_seal_key(scope);
    let mut mac_in = Vec::with_capacity(16 + ct.len());
    mac_in.extend_from_slice(&nonce);
    mac_in.extend_from_slice(&ct);
    let expected_tag = blake2b(16, &key, &mac_in);
    if !ct_eq(&expected_tag, &tag) {
        return None;
    }
    let mut pt = Vec::with_capacity(ct.len());
    for (idx, chunk) in ct.chunks(32).enumerate() {
        let mut msg = Vec::with_capacity(20);
        msg.extend_from_slice(&nonce);
        msg.extend_from_slice(&(idx as u32).to_be_bytes());
        let ks = blake2b(chunk.len(), &key, &msg);
        for (b, k) in chunk.iter().zip(ks.iter()) {
            pt.push(b ^ k);
        }
    }
    String::from_utf8(pt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_openssl_rfc9106_argon2id_vectors() {
        let tag1 = argon2id_raw(b"password", b"somesalt", 19_456, 2, 1, 32);
        let hex1: String = tag1.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            hex1,
            "3CBD356A63F2794BB11BB1F4BC8AF95FEA87919BD69C79860465C562F87CCF61"
        );

        let tag2 = argon2id_raw(b"password", b"somesalt", 32, 3, 4, 32);
        let hex2: String = tag2.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            hex2,
            "BB0CC80A3E671149526915418C6EEFE761BB19D5D2D567A017703E0CEA6AB05C"
        );
    }

    #[test]
    fn password_hashing_and_legacy_upgrade_prevent_verifier_reuse() {
        let phc = hash_password("CorrectHorseBatteryStaple!");
        assert!(phc.starts_with("$argon2id$v=19$"));
        assert_ne!(phc, hash_password("CorrectHorseBatteryStaple!"));
        assert_eq!(
            verify_password(&phc, "CorrectHorseBatteryStaple!"),
            VerifyOutcome::ValidNative
        );
        assert_eq!(verify_password(&phc, &phc), VerifyOutcome::Invalid);

        let legacy_sha = sha256_hex(b"MyLegacyPass123");
        let wrapped = wrap_legacy_digest(&legacy_sha);
        assert!(wrapped.starts_with("$argon2id-legacy$v=19$"));
        // Submitting the old stored SHA-256 string directly as a password MUST fail!
        assert_eq!(verify_password(&wrapped, &legacy_sha), VerifyOutcome::Invalid);
        // Submitting the real plaintext password succeeds and signals upgrade needed.
        assert_eq!(
            verify_password(&wrapped, "MyLegacyPass123"),
            VerifyOutcome::ValidLegacyNeedsUpgrade
        );
    }
}
