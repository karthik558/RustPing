// src/snmpv3.rs
//! Real RFC 3412 / 3414 / 3826 / 7860 SNMPv3 USM client, ASN.1 BER codec,
//! unified SNMPv2c + SNMPv3 GET/GETNEXT table walker, and MIB helpers.

use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use snmp::{SyncSession, Value as V2Value};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SnmpVersion {
    V2c,
    V3,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SecurityLevel {
    NoAuthNoPriv,
    AuthNoPriv,
    AuthPriv,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthProtocol {
    None,
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum PrivProtocol {
    None,
    Des,
    Aes128,
    Aes192,
    Aes256,
}

#[derive(Debug, Clone)]
pub struct SnmpCredentials {
    pub version: SnmpVersion,
    pub community: String,
    pub username: String,
    pub security_level: SecurityLevel,
    pub auth_protocol: AuthProtocol,
    pub auth_password: String,
    pub priv_protocol: PrivProtocol,
    pub priv_password: String,
    pub context_name: String,
}

impl Default for SnmpCredentials {
    fn default() -> Self {
        Self {
            version: SnmpVersion::V2c,
            community: "public".to_string(),
            username: String::new(),
            security_level: SecurityLevel::NoAuthNoPriv,
            auth_protocol: AuthProtocol::Sha256,
            auth_password: String::new(),
            priv_protocol: PrivProtocol::Aes128,
            priv_password: String::new(),
            context_name: String::new(),
        }
    }
}

impl SnmpCredentials {
    pub fn parse_from_fields(
        version: Option<&str>,
        community: Option<&str>,
        username: Option<&str>,
        security_level: Option<&str>,
        auth_protocol: Option<&str>,
        auth_password: Option<&str>,
        priv_protocol: Option<&str>,
        priv_password: Option<&str>,
    ) -> Self {
        let ver_str = version.unwrap_or("").trim().to_ascii_lowercase();
        let is_v3 = ver_str == "v3"
            || ver_str == "3"
            || (ver_str.is_empty() && username.is_some_and(|u| !u.trim().is_empty()));
        if !is_v3 {
            return Self {
                version: SnmpVersion::V2c,
                community: community
                    .filter(|c| !c.trim().is_empty())
                    .unwrap_or("public")
                    .to_string(),
                ..Default::default()
            };
        }
        let auth_proto = match auth_protocol
            .unwrap_or("SHA256")
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "NONE" => AuthProtocol::None,
            "MD5" => AuthProtocol::Md5,
            "SHA" | "SHA1" | "SHA-1" => AuthProtocol::Sha1,
            "SHA512" | "SHA-512" => AuthProtocol::Sha512,
            _ => AuthProtocol::Sha256,
        };
        let priv_proto = match priv_protocol
            .unwrap_or("AES128")
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "NONE" => PrivProtocol::None,
            "DES" | "CBC-DES" => PrivProtocol::Des,
            "AES192" | "AES-192" => PrivProtocol::Aes192,
            "AES256" | "AES-256" => PrivProtocol::Aes256,
            _ => PrivProtocol::Aes128,
        };
        let auth_pw = auth_password.unwrap_or("").to_string();
        let priv_pw = priv_password.unwrap_or("").to_string();
        let sec = match security_level
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "noauthnopriv" => SecurityLevel::NoAuthNoPriv,
            "authnopriv" => SecurityLevel::AuthNoPriv,
            "authpriv" => SecurityLevel::AuthPriv,
            _ => {
                if !priv_pw.is_empty() && !auth_pw.is_empty() {
                    SecurityLevel::AuthPriv
                } else if !auth_pw.is_empty() {
                    SecurityLevel::AuthNoPriv
                } else {
                    SecurityLevel::NoAuthNoPriv
                }
            }
        };
        Self {
            version: SnmpVersion::V3,
            community: community.unwrap_or("public").to_string(),
            username: username.unwrap_or("").trim().to_string(),
            security_level: sec,
            auth_protocol: if sec == SecurityLevel::NoAuthNoPriv {
                AuthProtocol::None
            } else {
                auth_proto
            },
            auth_password: auth_pw,
            priv_protocol: if sec == SecurityLevel::AuthPriv {
                priv_proto
            } else {
                PrivProtocol::None
            },
            priv_password: priv_pw,
            context_name: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SnmpValue {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    IpAddress([u8; 4]),
    Counter32(u32),
    Unsigned32(u32),
    Timeticks(u32),
    Counter64(u64),
    EndOfMibView,
    NoSuchObject,
    NoSuchInstance,
}

impl SnmpValue {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            SnmpValue::Integer(v) if *v >= 0 => Some(*v as u64),
            SnmpValue::Counter32(v) | SnmpValue::Unsigned32(v) | SnmpValue::Timeticks(v) => {
                Some(*v as u64)
            }
            SnmpValue::Counter64(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            SnmpValue::Integer(v) => Some(*v as f64),
            SnmpValue::Counter32(v) | SnmpValue::Unsigned32(v) => Some(*v as f64),
            SnmpValue::Timeticks(v) => Some((*v / 100) as f64),
            SnmpValue::Counter64(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn display(&self) -> String {
        match self {
            SnmpValue::Integer(n) => n.to_string(),
            SnmpValue::Counter32(n) => n.to_string(),
            SnmpValue::Unsigned32(n) => n.to_string(),
            SnmpValue::Counter64(n) => n.to_string(),
            SnmpValue::Timeticks(n) => format!("{} ticks ({}s)", n, n / 100),
            SnmpValue::OctetString(b) => {
                if let Ok(s) = std::str::from_utf8(b) {
                    if s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t') {
                        return s.to_string();
                    }
                }
                b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
            }
            SnmpValue::Oid(o) => format_oid(o),
            SnmpValue::IpAddress(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            SnmpValue::Null => "NULL".to_string(),
            SnmpValue::EndOfMibView => "EndOfMibView".to_string(),
            SnmpValue::NoSuchObject => "NoSuchObject".to_string(),
            SnmpValue::NoSuchInstance => "NoSuchInstance".to_string(),
        }
    }

    pub fn is_exception(&self) -> bool {
        matches!(
            self,
            SnmpValue::EndOfMibView | SnmpValue::NoSuchObject | SnmpValue::NoSuchInstance
        )
    }
}

pub fn format_oid(oid: &[u32]) -> String {
    oid.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

pub fn parse_oid(s: &str) -> Result<Vec<u32>, String> {
    let parts: Vec<u32> = s
        .trim()
        .trim_start_matches('.')
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>().map_err(|_| format!("Invalid OID segment '{p}'")))
        .collect::<Result<Vec<_>, _>>()?;
    if parts.len() < 2 {
        return Err("OID must contain at least 2 subidentifiers".to_string());
    }
    Ok(parts)
}

// =========================================================================
// FIPS 180-4 SHA-1 (pure Rust, self-contained)
// =========================================================================

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut buf = Vec::with_capacity(data.len() + 72);
    buf.extend_from_slice(data);
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (idx, word) in h.into_iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1_digest(key);
        k_pad[..20].copy_from_slice(&digest);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

// =========================================================================
// FIPS 197 AES-128 / AES-192 / AES-256 & CFB-128 (RFC 3826)
// =========================================================================

const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const AES_RCON: [u32; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

fn aes_key_expansion(key: &[u8]) -> (usize, Vec<[u8; 16]>) {
    let nk = match key.len() {
        16 => 4,
        24 => 6,
        _ => 8,
    };
    let nr = nk + 6;
    let total_words = 4 * (nr + 1);
    let mut w = vec![0u32; total_words];
    for i in 0..nk {
        w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in nk..total_words {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = temp.rotate_left(8);
            let b = temp.to_be_bytes();
            temp = u32::from_be_bytes([
                AES_SBOX[b[0] as usize],
                AES_SBOX[b[1] as usize],
                AES_SBOX[b[2] as usize],
                AES_SBOX[b[3] as usize],
            ]) ^ (AES_RCON[i / nk] << 24);
        } else if nk > 6 && i % nk == 4 {
            let b = temp.to_be_bytes();
            temp = u32::from_be_bytes([
                AES_SBOX[b[0] as usize],
                AES_SBOX[b[1] as usize],
                AES_SBOX[b[2] as usize],
                AES_SBOX[b[3] as usize],
            ]);
        }
        w[i] = w[i - nk] ^ temp;
    }
    let round_keys = (0..=nr)
        .map(|r| {
            let mut rk = [0u8; 16];
            for c in 0..4 {
                rk[c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c].to_be_bytes());
            }
            rk
        })
        .collect();
    (nr, round_keys)
}

pub fn aes_encrypt_block(key: &[u8], input: [u8; 16]) -> [u8; 16] {
    let (nr, rk) = aes_key_expansion(key);
    let mut state = input;
    for i in 0..16 {
        state[i] ^= rk[0][i];
    }
    for round in 1..=nr {
        for b in &mut state {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows (column-major state[row + 4*col])
        let s = state;
        state[1] = s[5]; state[5] = s[9]; state[9] = s[13]; state[13] = s[1];
        state[2] = s[10]; state[6] = s[14]; state[10] = s[2]; state[14] = s[6];
        state[3] = s[15]; state[7] = s[3]; state[11] = s[7]; state[15] = s[11];
        if round < nr {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                state[i] ^= t ^ xtime(a0 ^ a1);
                state[i + 1] ^= t ^ xtime(a1 ^ a2);
                state[i + 2] ^= t ^ xtime(a2 ^ a3);
                state[i + 3] ^= t ^ xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            state[i] ^= rk[round][i];
        }
    }
    state
}

fn aes_cfb128_crypt(key: &[u8], iv: [u8; 16], data: &[u8], encrypt: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut feedback = iv;
    for chunk in data.chunks(16) {
        let keystream = aes_encrypt_block(key, feedback);
        let mut cblock = [0u8; 16];
        for (i, &byte) in chunk.iter().enumerate() {
            let x = byte ^ keystream[i];
            out.push(x);
            cblock[i] = if encrypt { x } else { byte };
        }
        if chunk.len() == 16 {
            feedback = cblock;
        }
    }
    out
}

// =========================================================================
// FIPS 46-3 DES CBC-DES (RFC 3414)
// =========================================================================

const DES_PC1: [usize; 56] = [
    57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4,
];
const DES_PC2: [usize; 48] = [
    14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32,
];
const DES_IP: [usize; 64] = [
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7,
];
const DES_FP: [usize; 64] = [
    40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25,
];
const DES_E: [usize; 48] = [
    32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
    16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1,
];
const DES_P: [usize; 32] = [
    16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25,
];
const DES_SHIFTS: [u32; 16] = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const DES_SBOX: [[[u8; 16]; 4]; 8] = [
    [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],[0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],[4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],[15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
    [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],[3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],[0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],[13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]],
    [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],[13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],[13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],[1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
    [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],[13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],[10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],[3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
    [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],[14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],[4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],[11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
    [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],[10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],[9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],[4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
    [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],[13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],[1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],[6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
    [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],[1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],[7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],[2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]],
];

fn permute64(val: u64, table: &[usize], in_bits: usize) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        out = (out << 1) | ((val >> (in_bits - pos)) & 1);
    }
    out
}

fn des_subkeys(key8: &[u8]) -> [u64; 16] {
    let k = u64::from_be_bytes(key8[..8].try_into().unwrap());
    let cd = permute64(k, &DES_PC1, 64);
    let mut c = (cd >> 28) & 0x0fff_ffff;
    let mut d = cd & 0x0fff_ffff;
    let mut subkeys = [0u64; 16];
    for i in 0..16 {
        let s = DES_SHIFTS[i];
        c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
        d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
        subkeys[i] = permute64((c << 28) | d, &DES_PC2, 56);
    }
    subkeys
}

fn des_crypt_block(subkeys: &[u64; 16], block: [u8; 8], encrypt: bool) -> [u8; 8] {
    let ip = permute64(u64::from_be_bytes(block), &DES_IP, 64);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for round in 0..16 {
        let sk = subkeys[if encrypt { round } else { 15 - round }];
        let expanded = permute64(r as u64, &DES_E, 32) ^ sk;
        let mut s_out = 0u32;
        for box_idx in 0..8 {
            let chunk = ((expanded >> ((7 - box_idx) * 6)) & 0x3f) as usize;
            let row = ((chunk & 0x20) >> 4) | (chunk & 1);
            let col = (chunk >> 1) & 0x0f;
            s_out = (s_out << 4) | (DES_SBOX[box_idx][row][col] as u32);
        }
        let f = permute64(s_out as u64, &DES_P, 32) as u32;
        let next_r = l ^ f;
        l = r;
        r = next_r;
    }
    let combined = ((r as u64) << 32) | (l as u64);
    permute64(combined, &DES_FP, 64).to_be_bytes()
}

fn des_cbc_crypt(key8: &[u8], iv: [u8; 8], data: &[u8], encrypt: bool) -> Vec<u8> {
    let subkeys = des_subkeys(key8);
    if encrypt {
        let pad_len = (8 - (data.len() % 8)) % 8;
        let pad_byte = if pad_len == 0 { 0u8 } else { pad_len as u8 };
        let mut padded = data.to_vec();
        padded.resize(data.len() + pad_len, pad_byte);
        let mut out = Vec::with_capacity(padded.len());
        let mut prev = iv;
        for blk in padded.chunks_exact(8) {
            let mut xored = [0u8; 8];
            for i in 0..8 {
                xored[i] = blk[i] ^ prev[i];
            }
            let c = des_crypt_block(&subkeys, xored, true);
            out.extend_from_slice(&c);
            prev = c;
        }
        out
    } else {
        let mut out = Vec::with_capacity(data.len());
        let mut prev = iv;
        for blk in data.chunks_exact(8) {
            let mut b = [0u8; 8];
            b.copy_from_slice(blk);
            let p = des_crypt_block(&subkeys, b, false);
            for i in 0..8 {
                out.push(p[i] ^ prev[i]);
            }
            prev = b;
        }
        out
    }
}

// =========================================================================
// RFC 3414 Key Localization & USM HMAC/Encryption Helpers
// =========================================================================

pub fn hash_with_auth_proto(proto: AuthProtocol, data: &[u8]) -> Vec<u8> {
    match proto {
        AuthProtocol::Md5 => Md5::digest(data).to_vec(),
        AuthProtocol::Sha1 => sha1_digest(data).to_vec(),
        AuthProtocol::Sha256 => Sha256::digest(data).to_vec(),
        AuthProtocol::Sha512 => Sha512::digest(data).to_vec(),
        AuthProtocol::None => Vec::new(),
    }
}

pub fn password_to_key(proto: AuthProtocol, password: &str, engine_id: &[u8]) -> Vec<u8> {
    if proto == AuthProtocol::None || password.is_empty() {
        return Vec::new();
    }
    let pw = password.as_bytes();
    let mut expanded = Vec::with_capacity(1_048_576);
    while expanded.len() < 1_048_576 {
        let take = (1_048_576 - expanded.len()).min(pw.len());
        expanded.extend_from_slice(&pw[..take]);
    }
    let ku = hash_with_auth_proto(proto, &expanded);
    let mut loc = Vec::with_capacity(ku.len() * 2 + engine_id.len());
    loc.extend_from_slice(&ku);
    loc.extend_from_slice(engine_id);
    loc.extend_from_slice(&ku);
    hash_with_auth_proto(proto, &loc)
}

fn priv_key_from_password(
    auth_proto: AuthProtocol,
    priv_proto: PrivProtocol,
    password: &str,
    engine_id: &[u8],
) -> Vec<u8> {
    let needed = match priv_proto {
        PrivProtocol::None => return Vec::new(),
        PrivProtocol::Des | PrivProtocol::Aes128 => 16,
        PrivProtocol::Aes192 => 24,
        PrivProtocol::Aes256 => 32,
    };
    let effective_auth = if auth_proto == AuthProtocol::None {
        AuthProtocol::Sha256
    } else {
        auth_proto
    };
    let mut key = password_to_key(effective_auth, password, engine_id);
    while key.len() < needed {
        let ext = hash_with_auth_proto(effective_auth, &key);
        let mut combined = key.clone();
        combined.extend_from_slice(&ext);
        let next = hash_with_auth_proto(effective_auth, &combined);
        key.extend_from_slice(&next);
    }
    key.truncate(needed);
    key
}

fn auth_mac_len(proto: AuthProtocol) -> usize {
    match proto {
        AuthProtocol::None => 0,
        AuthProtocol::Md5 | AuthProtocol::Sha1 => 12,
        AuthProtocol::Sha256 => 16,
        AuthProtocol::Sha512 => 32,
    }
}

fn compute_usm_hmac(proto: AuthProtocol, auth_key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mac_len = auth_mac_len(proto);
    let mut out = match proto {
        AuthProtocol::None => Vec::new(),
        AuthProtocol::Md5 => {
            let mut m = <Hmac<Md5> as Mac>::new_from_slice(auth_key).unwrap();
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        AuthProtocol::Sha1 => hmac_sha1(auth_key, msg).to_vec(),
        AuthProtocol::Sha256 => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(auth_key).unwrap();
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        AuthProtocol::Sha512 => {
            let mut m = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).unwrap();
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
    };
    out.truncate(mac_len);
    out
}

fn const_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// =========================================================================
// ASN.1 / BER Encoder & Decoder
// =========================================================================

fn ber_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(tag);
    let len = payload.len();
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(payload);
    out
}

fn ber_int(val: i64) -> Vec<u8> {
    if val == 0 {
        return ber_tlv(0x02, &[0]);
    }
    let bytes = val.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        if val >= 0 && bytes[start] == 0 && (bytes[start + 1] & 0x80) == 0 {
            start += 1;
        } else if val < 0 && bytes[start] == 0xff && (bytes[start + 1] & 0x80) != 0 {
            start += 1;
        } else {
            break;
        }
    }
    ber_tlv(0x02, &bytes[start..])
}

fn ber_oid(oid: &[u32]) -> Vec<u8> {
    let mut content = Vec::new();
    let first = oid.first().copied().unwrap_or(1) * 40 + oid.get(1).copied().unwrap_or(3);
    content.push(first as u8);
    for &sub in oid.iter().skip(2) {
        if sub == 0 {
            content.push(0);
        } else {
            let mut stack = [0u8; 6];
            let mut idx = 0;
            let mut v = sub;
            while v > 0 {
                stack[idx] = (v & 0x7f) as u8;
                idx += 1;
                v >>= 7;
            }
            for k in (0..idx).rev() {
                let b = if k > 0 { stack[k] | 0x80 } else { stack[k] };
                content.push(b);
            }
        }
    }
    ber_tlv(0x06, &content)
}

fn ber_read_tlv(data: &[u8], pos: &mut usize) -> Result<(u8, usize, usize), String> {
    if *pos >= data.len() {
        return Err("Unexpected end of BER data".into());
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err("Truncated BER length".into());
    }
    let l0 = data[*pos];
    *pos += 1;
    let len = if l0 & 0x80 == 0 {
        l0 as usize
    } else {
        let count = (l0 & 0x7f) as usize;
        if count == 0 || count > 4 || *pos + count > data.len() {
            return Err("Invalid BER long length".into());
        }
        let mut l = 0usize;
        for _ in 0..count {
            l = (l << 8) | (data[*pos] as usize);
            *pos += 1;
        }
        l
    };
    if *pos + len > data.len() {
        return Err("BER element extends past packet end".into());
    }
    let start = *pos;
    *pos += len;
    Ok((tag, start, start + len))
}

fn decode_int(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut acc: i64 = if (bytes[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in bytes {
        acc = (acc << 8) | (b as i64);
    }
    acc
}

fn decode_uint(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | (b as u64);
    }
    acc
}

fn decode_oid(bytes: &[u8]) -> Result<Vec<u32>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut oid = Vec::new();
    let b0 = bytes[0] as u32;
    oid.push(b0 / 40);
    oid.push(b0 % 40);
    let mut i = 1;
    while i < bytes.len() {
        let mut val = 0u32;
        loop {
            if i >= bytes.len() {
                return Err("Truncated OID subidentifier".into());
            }
            let b = bytes[i];
            i += 1;
            val = (val << 7) | ((b & 0x7f) as u32);
            if b & 0x80 == 0 {
                break;
            }
        }
        oid.push(val);
    }
    Ok(oid)
}

fn decode_snmp_value(tag: u8, bytes: &[u8]) -> Result<SnmpValue, String> {
    match tag {
        0x02 => Ok(SnmpValue::Integer(decode_int(bytes))),
        0x04 => Ok(SnmpValue::OctetString(bytes.to_vec())),
        0x05 => Ok(SnmpValue::Null),
        0x06 => Ok(SnmpValue::Oid(decode_oid(bytes)?)),
        0x40 if bytes.len() == 4 => Ok(SnmpValue::IpAddress([bytes[0], bytes[1], bytes[2], bytes[3]])),
        0x41 => Ok(SnmpValue::Counter32(decode_uint(bytes) as u32)),
        0x42 => Ok(SnmpValue::Unsigned32(decode_uint(bytes) as u32)),
        0x43 => Ok(SnmpValue::Timeticks(decode_uint(bytes) as u32)),
        0x46 => Ok(SnmpValue::Counter64(decode_uint(bytes))),
        0x80 => Ok(SnmpValue::NoSuchObject),
        0x81 => Ok(SnmpValue::NoSuchInstance),
        0x82 => Ok(SnmpValue::EndOfMibView),
        _ => Ok(SnmpValue::OctetString(bytes.to_vec())),
    }
}

pub fn encode_pdu(pdu_tag: u8, request_id: i64, varbind_oids: &[Vec<u32>]) -> Vec<u8> {
    let mut vblist = Vec::new();
    for oid in varbind_oids {
        let mut vb = Vec::new();
        vb.extend_from_slice(&ber_oid(oid));
        vb.extend_from_slice(&ber_tlv(0x05, &[]));
        vblist.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&ber_int(request_id));
    pdu.extend_from_slice(&ber_int(0));
    pdu.extend_from_slice(&ber_int(0));
    pdu.extend_from_slice(&ber_tlv(0x30, &vblist));
    ber_tlv(pdu_tag, &pdu)
}

#[derive(Debug, Clone)]
pub struct DecodedPdu {
    pub pdu_tag: u8,
    pub request_id: i64,
    pub error_status: i64,
    pub error_index: i64,
    pub varbinds: Vec<(Vec<u32>, SnmpValue)>,
}

pub fn decode_pdu(bytes: &[u8]) -> Result<DecodedPdu, String> {
    let mut pos = 0;
    let (pdu_tag, pdu_s, pdu_e) = ber_read_tlv(bytes, &mut pos)?;
    let pdu_slice = &bytes[pdu_s..pdu_e];
    let mut p = 0;
    let (_, s, e) = ber_read_tlv(pdu_slice, &mut p)?;
    let request_id = decode_int(&pdu_slice[s..e]);
    let (_, s, e) = ber_read_tlv(pdu_slice, &mut p)?;
    let error_status = decode_int(&pdu_slice[s..e]);
    let (_, s, e) = ber_read_tlv(pdu_slice, &mut p)?;
    let error_index = decode_int(&pdu_slice[s..e]);
    let (_, vs, ve) = ber_read_tlv(pdu_slice, &mut p)?;
    let vbl = &pdu_slice[vs..ve];
    let mut vp = 0;
    let mut varbinds = Vec::new();
    while vp < vbl.len() {
        let (_, bs, be) = ber_read_tlv(vbl, &mut vp)?;
        let item = &vbl[bs..be];
        let mut ip = 0;
        let (_, os, oe) = ber_read_tlv(item, &mut ip)?;
        let oid = decode_oid(&item[os..oe])?;
        let (vtag, vals, vale) = ber_read_tlv(item, &mut ip)?;
        let val = decode_snmp_value(vtag, &item[vals..vale])?;
        varbinds.push((oid, val));
    }
    Ok(DecodedPdu {
        pdu_tag,
        request_id,
        error_status,
        error_index,
        varbinds,
    })
}

pub fn encode_v3_message(
    msg_id: i64,
    flags: u8,
    engine_id: &[u8],
    engine_boots: i64,
    engine_time: i64,
    username: &str,
    auth_proto: AuthProtocol,
    auth_key: &[u8],
    priv_proto: PrivProtocol,
    priv_key: &[u8],
    context_name: &str,
    pdu_bytes: &[u8],
) -> Vec<u8> {
    let auth_flag = (flags & 0x01) != 0 && auth_proto != AuthProtocol::None && !auth_key.is_empty();
    let priv_flag = (flags & 0x02) != 0 && priv_proto != PrivProtocol::None && !priv_key.is_empty();

    let mut scoped_pdu = Vec::new();
    scoped_pdu.extend_from_slice(&ber_tlv(0x04, engine_id));
    scoped_pdu.extend_from_slice(&ber_tlv(0x04, context_name.as_bytes()));
    scoped_pdu.extend_from_slice(pdu_bytes);
    let scoped_tlv = ber_tlv(0x30, &scoped_pdu);

    let (msg_data_tlv, priv_params) = if priv_flag {
        let mut salt = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let cipher = match priv_proto {
            PrivProtocol::Aes128 | PrivProtocol::Aes192 | PrivProtocol::Aes256 => {
                let mut iv = [0u8; 16];
                iv[0..4].copy_from_slice(&(engine_boots as u32).to_be_bytes());
                iv[4..8].copy_from_slice(&(engine_time as u32).to_be_bytes());
                iv[8..16].copy_from_slice(&salt);
                aes_cfb128_crypt(priv_key, iv, &scoped_tlv, true)
            }
            PrivProtocol::Des => {
                let mut iv = [0u8; 8];
                let pre_iv = &priv_key[8..16];
                for i in 0..8 {
                    iv[i] = pre_iv[i] ^ salt[i];
                }
                des_cbc_crypt(&priv_key[..8], iv, &scoped_tlv, true)
            }
            PrivProtocol::None => scoped_tlv.clone(),
        };
        (ber_tlv(0x04, &cipher), salt.to_vec())
    } else {
        (scoped_tlv, Vec::new())
    };

    let auth_len = if auth_flag { auth_mac_len(auth_proto) } else { 0 };
    let auth_placeholder = vec![0u8; auth_len];

    // Build UsmSecurityParameters sequence with deterministic tracking of auth digest bytes
    let mut usm_seq_body = Vec::new();
    usm_seq_body.extend_from_slice(&ber_tlv(0x04, engine_id));
    usm_seq_body.extend_from_slice(&ber_int(engine_boots));
    usm_seq_body.extend_from_slice(&ber_int(engine_time));
    usm_seq_body.extend_from_slice(&ber_tlv(0x04, username.as_bytes()));
    let auth_tlv = ber_tlv(0x04, &auth_placeholder);
    let auth_rel_in_usm = usm_seq_body.len() + (auth_tlv.len() - auth_len);
    usm_seq_body.extend_from_slice(&auth_tlv);
    usm_seq_body.extend_from_slice(&ber_tlv(0x04, &priv_params));
    let usm_seq = ber_tlv(0x30, &usm_seq_body);
    let usm_header_len = usm_seq.len() - usm_seq_body.len();
    let sec_params_tlv = ber_tlv(0x04, &usm_seq);
    let sec_params_hdr_len = sec_params_tlv.len() - usm_seq.len();

    let mut global_body = Vec::new();
    global_body.extend_from_slice(&ber_int(msg_id));
    global_body.extend_from_slice(&ber_int(65507));
    global_body.extend_from_slice(&ber_tlv(0x04, &[flags]));
    global_body.extend_from_slice(&ber_int(3)); // USM = 3
    let global_tlv = ber_tlv(0x30, &global_body);

    let mut top_body = Vec::new();
    top_body.extend_from_slice(&ber_int(3)); // msgVersion = 3
    top_body.extend_from_slice(&global_tlv);
    let auth_offset_in_top_body = top_body.len() + sec_params_hdr_len + usm_header_len + auth_rel_in_usm;
    top_body.extend_from_slice(&sec_params_tlv);
    top_body.extend_from_slice(&msg_data_tlv);

    let mut full_msg = ber_tlv(0x30, &top_body);
    if auth_flag && auth_len > 0 {
        let top_hdr_len = full_msg.len() - top_body.len();
        let digest_offset = top_hdr_len + auth_offset_in_top_body;
        let mac = compute_usm_hmac(auth_proto, auth_key, &full_msg);
        full_msg[digest_offset..digest_offset + auth_len].copy_from_slice(&mac);
    }
    full_msg
}

#[derive(Debug)]
pub struct DecodedV3Message {
    pub msg_id: i64,
    pub flags: u8,
    pub engine_id: Vec<u8>,
    pub engine_boots: i64,
    pub engine_time: i64,
    pub username: String,
    pub context_name: String,
    pub pdu: DecodedPdu,
}

pub fn decode_v3_message(
    packet: &[u8],
    creds: Option<&SnmpCredentials>,
) -> Result<DecodedV3Message, String> {
    let mut p = 0;
    let (_, ts, te) = ber_read_tlv(packet, &mut p)?;
    let top = &packet[ts..te];
    let mut tp = 0;
    let (_, vs, ve) = ber_read_tlv(top, &mut tp)?;
    if decode_int(&top[vs..ve]) != 3 {
        return Err("Not an SNMPv3 message".into());
    }
    let (_, gs, ge) = ber_read_tlv(top, &mut tp)?;
    let mut gp = 0;
    let (_, ms, me) = ber_read_tlv(&top[gs..ge], &mut gp)?;
    let msg_id = decode_int(&top[gs..ge][ms..me]);
    let (_, _, _) = ber_read_tlv(&top[gs..ge], &mut gp)?; // max size
    let (_, fs, fe) = ber_read_tlv(&top[gs..ge], &mut gp)?;
    let flags = top[gs..ge][fs..fe].first().copied().unwrap_or(0);
    let (_, _, _) = ber_read_tlv(&top[gs..ge], &mut gp)?; // security model

    let (_, ss, se) = ber_read_tlv(top, &mut tp)?;
    let usm_raw = &top[ss..se];
    let mut up = 0;
    let (_, us, ue) = ber_read_tlv(usm_raw, &mut up)?;
    let usm_seq = &usm_raw[us..ue];
    let mut uip = 0;
    let (_, es, ee) = ber_read_tlv(usm_seq, &mut uip)?;
    let engine_id = usm_seq[es..ee].to_vec();
    let (_, bs, be) = ber_read_tlv(usm_seq, &mut uip)?;
    let engine_boots = decode_int(&usm_seq[bs..be]);
    let (_, ts2, te2) = ber_read_tlv(usm_seq, &mut uip)?;
    let engine_time = decode_int(&usm_seq[ts2..te2]);
    let (_, uns, une) = ber_read_tlv(usm_seq, &mut uip)?;
    let username = String::from_utf8_lossy(&usm_seq[uns..une]).to_string();
    let (_, as_, ae_) = ber_read_tlv(usm_seq, &mut uip)?;
    let auth_params = &usm_seq[as_..ae_];
    let (_, ps, pe) = ber_read_tlv(usm_seq, &mut uip)?;
    let priv_params = &usm_seq[ps..pe];

    // Authenticate response if authFlag bit is set
    if (flags & 0x01) != 0 {
        if let Some(c) = creds {
            if c.auth_protocol != AuthProtocol::None && !c.auth_password.is_empty() {
                let auth_key = password_to_key(c.auth_protocol, &c.auth_password, &engine_id);
                let top_hdr_offset = ts;
                let auth_abs_start = top_hdr_offset + ss + us + as_;
                let auth_abs_end = top_hdr_offset + ss + us + ae_;
                let mut zeroed = packet.to_vec();
                for b in &mut zeroed[auth_abs_start..auth_abs_end] {
                    *b = 0;
                }
                let expected = compute_usm_hmac(c.auth_protocol, &auth_key, &zeroed);
                if !const_time_eq(auth_params, &expected) {
                    return Err("SNMPv3 HMAC verification failed".into());
                }
            }
        }
    }

    let (dtag, ds, de) = ber_read_tlv(top, &mut tp)?;
    let scoped_bytes = if (flags & 0x02) != 0 {
        let c = creds.ok_or_else(|| "Encrypted SNMPv3 payload without credentials".to_string())?;
        let pkey = priv_key_from_password(c.auth_protocol, c.priv_protocol, &c.priv_password, &engine_id);
        let cipher = &top[ds..de];
        if priv_params.len() != 8 {
            return Err("Invalid SNMPv3 msgPrivacyParameters length".into());
        }
        match c.priv_protocol {
            PrivProtocol::Aes128 | PrivProtocol::Aes192 | PrivProtocol::Aes256 => {
                let mut iv = [0u8; 16];
                iv[0..4].copy_from_slice(&(engine_boots as u32).to_be_bytes());
                iv[4..8].copy_from_slice(&(engine_time as u32).to_be_bytes());
                iv[8..16].copy_from_slice(priv_params);
                aes_cfb128_crypt(&pkey, iv, cipher, false)
            }
            PrivProtocol::Des => {
                let mut iv = [0u8; 8];
                for i in 0..8 {
                    iv[i] = pkey[8 + i] ^ priv_params[i];
                }
                des_cbc_crypt(&pkey[..8], iv, cipher, false)
            }
            PrivProtocol::None => cipher.to_vec(),
        }
    } else if dtag == 0x30 {
        ber_tlv(0x30, &top[ds..de])
    } else {
        top[ds..de].to_vec()
    };

    let mut sp = 0;
    let (_, scs, sce) = ber_read_tlv(&scoped_bytes, &mut sp)?;
    let scoped_seq = &scoped_bytes[scs..sce];
    let mut sip = 0;
    let (_, _, _) = ber_read_tlv(scoped_seq, &mut sip)?; // contextEngineID
    let (_, cns, cne) = ber_read_tlv(scoped_seq, &mut sip)?;
    let context_name = String::from_utf8_lossy(&scoped_seq[cns..cne]).to_string();
    let pdu = decode_pdu(&scoped_seq[sip..])?;

    Ok(DecodedV3Message {
        msg_id,
        flags,
        engine_id,
        engine_boots,
        engine_time,
        username,
        context_name,
        pdu,
    })
}

// =========================================================================
// Unified SNMPv2c / SNMPv3 Transport & High-Level MIB Operations
// =========================================================================

struct V3EngineState {
    engine_id: Vec<u8>,
    boots: i64,
    time: i64,
    next_msg_id: i64,
}

async fn v3_exchange(
    sock: &UdpSocket,
    packet: &[u8],
    creds: Option<&SnmpCredentials>,
) -> Result<DecodedV3Message, String> {
    sock.send(packet)
        .await
        .map_err(|e| format!("SNMPv3 send failed: {e}"))?;
    let mut buf = vec![0u8; 8192];
    let n = timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .map_err(|_| "SNMPv3 response timed out".to_string())?
        .map_err(|e| format!("SNMPv3 recv failed: {e}"))?;
    decode_v3_message(&buf[..n], creds)
}

async fn v3_discover_and_connect(
    addr: &str,
    creds: &SnmpCredentials,
) -> Result<(UdpSocket, V3EngineState), String> {
    let bind_addr = if addr.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;
    timeout(Duration::from_secs(2), sock.connect(addr))
        .await
        .map_err(|_| "UDP connect timed out".to_string())?
        .map_err(|e| format!("UDP connect failed: {e}"))?;

    let probe_pdu = encode_pdu(0xA0, 1, &[]);
    let msg_id = (rand::random::<u32>() & 0x7fff_ffff) as i64;
    let discovery_pkt = encode_v3_message(
        msg_id,
        0x04,
        &[],
        0,
        0,
        "",
        AuthProtocol::None,
        &[],
        PrivProtocol::None,
        &[],
        &creds.context_name,
        &probe_pdu,
    );
    let report = v3_exchange(&sock, &discovery_pkt, None).await?;
    if report.engine_id.is_empty() {
        return Err("Agent returned empty SNMPv3 authoritative engineID".into());
    }
    Ok((
        sock,
        V3EngineState {
            engine_id: report.engine_id,
            boots: report.engine_boots,
            time: report.engine_time,
            next_msg_id: msg_id + 1,
        },
    ))
}

async fn v3_send_pdu(
    sock: &UdpSocket,
    state: &mut V3EngineState,
    creds: &SnmpCredentials,
    pdu_tag: u8,
    oids: &[Vec<u32>],
) -> Result<DecodedPdu, String> {
    for attempt in 0..2 {
        let req_id = state.next_msg_id;
        state.next_msg_id += 1;
        let flags = match creds.security_level {
            SecurityLevel::NoAuthNoPriv => 0x04,
            SecurityLevel::AuthNoPriv => 0x05,
            SecurityLevel::AuthPriv => 0x07,
        };
        let auth_key = password_to_key(creds.auth_protocol, &creds.auth_password, &state.engine_id);
        let priv_key = priv_key_from_password(
            creds.auth_protocol,
            creds.priv_protocol,
            &creds.priv_password,
            &state.engine_id,
        );
        let pdu = encode_pdu(pdu_tag, req_id, oids);
        let pkt = encode_v3_message(
            req_id,
            flags,
            &state.engine_id,
            state.boots,
            state.time,
            &creds.username,
            creds.auth_protocol,
            &auth_key,
            creds.priv_protocol,
            &priv_key,
            &creds.context_name,
            &pdu,
        );
        let resp = v3_exchange(sock, &pkt, Some(creds)).await?;
        // Synchronize boots/time once if agent reports usmStatsNotInTimeWindows (0xA8 Report)
        if resp.pdu.pdu_tag == 0xA8 && attempt == 0 {
            state.boots = resp.engine_boots;
            state.time = resp.engine_time;
            continue;
        }
        if resp.pdu.error_status != 0 {
            return Err(format!("SNMPv3 agent error status {}", resp.pdu.error_status));
        }
        return Ok(resp.pdu);
    }
    Err("SNMPv3 time window synchronization failed".into())
}

pub async fn snmp_get(
    target: &str,
    port: u16,
    creds: &SnmpCredentials,
    oid: &[u32],
) -> Result<SnmpValue, String> {
    let addr = format!("{}:{}", target, port);
    match creds.version {
        SnmpVersion::V2c => {
            let comm = creds.community.clone();
            let oid_owned = oid.to_vec();
            tokio::task::spawn_blocking(move || -> Result<SnmpValue, String> {
                let mut sess = SyncSession::new(
                    addr.as_str(),
                    comm.as_bytes(),
                    Some(Duration::from_secs(2)),
                    0,
                )
                .map_err(|e| format!("SNMPv2c session error: {e:?}"))?;
                let mut resp = sess
                    .get(&oid_owned)
                    .map_err(|e| format!("SNMPv2c GET failed: {e:?}"))?;
                if let Some((_, v)) = resp.varbinds.next() {
                    Ok(v2_to_value(v))
                } else {
                    Err("Empty SNMPv2c response".into())
                }
            })
            .await
            .map_err(|e| e.to_string())?
        }
        SnmpVersion::V3 => {
            let (sock, mut state) = v3_discover_and_connect(&addr, creds).await?;
            let pdu = v3_send_pdu(&sock, &mut state, creds, 0xA0, &[oid.to_vec()]).await?;
            pdu.varbinds
                .into_iter()
                .next()
                .map(|(_, val)| val)
                .ok_or_else(|| "Empty SNMPv3 varbind list".into())
        }
    }
}

pub async fn snmp_walk(
    target: &str,
    port: u16,
    creds: &SnmpCredentials,
    base_oid: &[u32],
    max_items: usize,
) -> Result<Vec<(Vec<u32>, SnmpValue)>, String> {
    let addr = format!("{}:{}", target, port);
    match creds.version {
        SnmpVersion::V2c => {
            let comm = creds.community.clone();
            let root = base_oid.to_vec();
            tokio::task::spawn_blocking(move || -> Result<Vec<(Vec<u32>, SnmpValue)>, String> {
                let mut sess = SyncSession::new(
                    addr.as_str(),
                    comm.as_bytes(),
                    Some(Duration::from_secs(2)),
                    0,
                )
                .map_err(|e| format!("SNMPv2c session error: {e:?}"))?;
                let mut current = root.clone();
                let mut out = Vec::new();
                for _ in 0..max_items {
                    let mut resp = match sess.getnext(&current) {
                        Ok(r) => r,
                        Err(e) if out.is_empty() => return Err(format!("SNMPv2c walk failed: {e:?}")),
                        Err(_) => break,
                    };
                    let Some((oid_raw, val)) = resp.varbinds.next() else {
                        break;
                    };
                    let next_oid = parse_v2_oid(&format!("{oid_raw}"));
                    if !next_oid.starts_with(&root) || next_oid <= current {
                        break;
                    }
                    let converted = v2_to_value(val);
                    if converted.is_exception() {
                        break;
                    }
                    current = next_oid.clone();
                    out.push((next_oid, converted));
                }
                Ok(out)
            })
            .await
            .map_err(|e| e.to_string())?
        }
        SnmpVersion::V3 => {
            let (sock, mut state) = v3_discover_and_connect(&addr, creds).await?;
            let mut current = base_oid.to_vec();
            let mut out = Vec::new();
            for _ in 0..max_items {
                let pdu = v3_send_pdu(&sock, &mut state, creds, 0xA1, &[current.clone()]).await?;
                let Some((next_oid, val)) = pdu.varbinds.into_iter().next() else {
                    break;
                };
                if !next_oid.starts_with(base_oid) || next_oid <= current || val.is_exception() {
                    break;
                }
                current = next_oid.clone();
                out.push((next_oid, val));
            }
            Ok(out)
        }
    }
}

fn parse_v2_oid(s: &str) -> Vec<u32> {
    s.trim()
        .trim_start_matches('.')
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect()
}

fn v2_to_value(val: V2Value<'_>) -> SnmpValue {
    match val {
        V2Value::Integer(n) => SnmpValue::Integer(n),
        V2Value::OctetString(b) => SnmpValue::OctetString(b.to_vec()),
        V2Value::Counter32(n) => SnmpValue::Counter32(n),
        V2Value::Unsigned32(n) => SnmpValue::Unsigned32(n),
        V2Value::Timeticks(n) => SnmpValue::Timeticks(n),
        V2Value::Counter64(n) => SnmpValue::Counter64(n),
        V2Value::IpAddress(ip) => SnmpValue::IpAddress(ip),
        V2Value::ObjectIdentifier(oid) => SnmpValue::Oid(parse_v2_oid(&format!("{oid}"))),
        _ => SnmpValue::Null,
    }
}

#[derive(Debug, Clone)]
pub struct SnmpBandwidthMeasurement {
    pub rate_mbps: f64,
    pub window_bytes_delta: u64,
    pub curr_counter_octets: u64,
    pub window_start_utc: String,
    pub window_end_utc: String,
    pub elapsed_secs: f64,
}

pub async fn monitor_snmp_bandwidth_with_creds_detailed(
    ip: &str,
    port: u16,
    creds: &SnmpCredentials,
    if_index: u32,
) -> Option<SnmpBandwidthMeasurement> {
    let oid_hc = vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, if_index];
    let oid_32 = vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, if_index];
    let (use_oid, t1) = match snmp_get(ip, port, creds, &oid_hc).await {
        Ok(v) if v.as_u64().is_some() => (oid_hc, v.as_u64().unwrap()),
        _ => {
            let v = snmp_get(ip, port, creds, &oid_32).await.ok()?;
            (oid_32, v.as_u64()?)
        }
    };
    let start_utc = chrono::Utc::now();
    let sampled = Instant::now();
    tokio::time::sleep(Duration::from_millis(900)).await;
    let t2 = snmp_get(ip, port, creds, &use_oid).await.ok()?.as_u64()?;
    let end_utc = chrono::Utc::now();
    let delta_bytes = t2.checked_sub(t1)?;
    let elapsed = sampled.elapsed().as_secs_f64().max(0.1);
    let rate_mbps = (delta_bytes as f64 * 8.0 / elapsed / 1_000_000.0 * 100.0).round() / 100.0;
    Some(SnmpBandwidthMeasurement {
        rate_mbps,
        window_bytes_delta: delta_bytes,
        curr_counter_octets: t2,
        window_start_utc: start_utc.to_rfc3339(),
        window_end_utc: end_utc.to_rfc3339(),
        elapsed_secs: elapsed,
    })
}

pub async fn monitor_snmp_bandwidth_with_creds(
    ip: &str,
    port: u16,
    creds: &SnmpCredentials,
    if_index: u32,
) -> Option<f64> {
    monitor_snmp_bandwidth_with_creds_detailed(ip, port, creds, if_index)
        .await
        .map(|m| m.rate_mbps)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredSnmpInterface {
    pub index: u32,
    pub name: String,
    pub speed_mbps: u64,
    pub oper_status: String,
    pub in_octets_oid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredSnmpStorage {
    pub index: u32,
    pub description: String,
    pub used_pct: Option<f64>,
    pub oid: String,
}

#[derive(Debug, Clone, Default)]
pub struct SnmpInventory {
    pub sys_descr: String,
    pub sys_name: String,
    pub interfaces: Vec<DiscoveredSnmpInterface>,
    pub storages: Vec<DiscoveredSnmpStorage>,
}

pub async fn discover_snmp_inventory(
    target: &str,
    port: u16,
    creds: &SnmpCredentials,
) -> Result<SnmpInventory, String> {
    let sys_descr = snmp_get(target, port, creds, &[1, 3, 6, 1, 2, 1, 1, 1, 0])
        .await?
        .display();
    let sys_name = snmp_get(target, port, creds, &[1, 3, 6, 1, 2, 1, 1, 5, 0])
        .await
        .map(|v| v.display())
        .unwrap_or_default();

    let mut descr_map: BTreeMap<u32, String> = BTreeMap::new();
    let mut speed_map: BTreeMap<u32, u64> = BTreeMap::new();
    let mut status_map: BTreeMap<u32, String> = BTreeMap::new();

    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2], 64).await {
        for (oid, val) in rows {
            if let Some(&idx) = oid.last() {
                descr_map.insert(idx, val.display());
            }
        }
    }
    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 5], 64).await {
        for (oid, val) in rows {
            if let Some(&idx) = oid.last() {
                if let Some(bps) = val.as_u64() {
                    speed_map.insert(idx, bps / 1_000_000);
                }
            }
        }
    }
    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8], 64).await {
        for (oid, val) in rows {
            if let Some(&idx) = oid.last() {
                let st = match val.as_u64() {
                    Some(1) => "up",
                    Some(2) => "down",
                    _ => "unknown",
                };
                status_map.insert(idx, st.to_string());
            }
        }
    }

    let interfaces = descr_map
        .into_iter()
        .map(|(idx, name)| DiscoveredSnmpInterface {
            index: idx,
            name,
            speed_mbps: *speed_map.get(&idx).unwrap_or(&0),
            oper_status: status_map.get(&idx).cloned().unwrap_or_else(|| "up".into()),
            in_octets_oid: format!("1.3.6.1.2.1.2.2.1.10.{idx}"),
        })
        .collect();

    let mut st_desc: BTreeMap<u32, String> = BTreeMap::new();
    let mut st_size: BTreeMap<u32, u64> = BTreeMap::new();
    let mut st_used: BTreeMap<u32, u64> = BTreeMap::new();
    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3], 32).await {
        for (oid, val) in rows {
            if let Some(&idx) = oid.last() {
                st_desc.insert(idx, val.display());
            }
        }
    }
    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5], 32).await {
        for (oid, val) in rows {
            if let Some(&idx) = oid.last() {
                if let Some(n) = val.as_u64() {
                    st_size.insert(idx, n);
                }
            }
        }
    }
    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6], 32).await {
        for (oid, val) in rows {
            if let Some(&idx) = oid.last() {
                if let Some(n) = val.as_u64() {
                    st_used.insert(idx, n);
                }
            }
        }
    }
    let storages = st_desc
        .into_iter()
        .map(|(idx, description)| {
            let pct = match (st_size.get(&idx), st_used.get(&idx)) {
                (Some(&total), Some(&used)) if total > 0 => {
                    Some(((used as f64 / total as f64) * 1000.0).round() / 10.0)
                }
                _ => None,
            };
            DiscoveredSnmpStorage {
                index: idx,
                description,
                used_pct: pct,
                oid: format!("1.3.6.1.2.1.25.2.3.1.6.{idx}"),
            }
        })
        .collect();

    Ok(SnmpInventory {
        sys_descr,
        sys_name,
        interfaces,
        storages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_response_varbinds(
        pdu_tag: u8,
        req_id: i64,
        vbs: &[(Vec<u32>, SnmpValue)],
    ) -> Vec<u8> {
        let mut vblist = Vec::new();
        for (oid, val) in vbs {
            let mut vb = Vec::new();
            vb.extend_from_slice(&ber_oid(oid));
            let val_tlv = match val {
                SnmpValue::Integer(n) => ber_int(*n),
                SnmpValue::OctetString(b) => ber_tlv(0x04, b),
                SnmpValue::Counter32(n) => ber_tlv(0x41, &n.to_be_bytes()),
                SnmpValue::Unsigned32(n) => ber_tlv(0x42, &n.to_be_bytes()),
                SnmpValue::Counter64(n) => ber_tlv(0x46, &n.to_be_bytes()),
                SnmpValue::EndOfMibView => ber_tlv(0x82, &[]),
                _ => ber_tlv(0x05, &[]),
            };
            vb.extend_from_slice(&val_tlv);
            vblist.extend_from_slice(&ber_tlv(0x30, &vb));
        }
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&ber_int(req_id));
        pdu.extend_from_slice(&ber_int(0));
        pdu.extend_from_slice(&ber_int(0));
        pdu.extend_from_slice(&ber_tlv(0x30, &vblist));
        ber_tlv(pdu_tag, &pdu)
    }

    #[test]
    fn fips197_aes128_and_aes256_vectors_match() {
        // NIST FIPS 197 Appendix B (AES-128)
        let key128 = [
            0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c,
        ];
        let pt = [
            0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34,
        ];
        let ct = aes_encrypt_block(&key128, pt);
        assert_eq!(
            ct,
            [0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32]
        );

        // NIST FIPS 197 Appendix C.3 (AES-256)
        let key256: [u8; 32] = [
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
            0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        ];
        let pt256: [u8; 16] = [
            0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,
        ];
        let ct256 = aes_encrypt_block(&key256, pt256);
        assert_eq!(
            ct256,
            [0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89]
        );
    }

    #[test]
    fn rfc3414_localized_keys_match_vectors() {
        // RFC 3414 A.3.1 & A.3.2 standard test vectors
        let engine_id = [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02];
        let md5_key = password_to_key(AuthProtocol::Md5, "maplesyrup", &engine_id);
        assert_eq!(
            md5_key,
            vec![0x52,0x6f,0x5e,0xed,0x9f,0xcc,0xe2,0x6f,0x89,0x64,0xc2,0x93,0x07,0x87,0xd8,0x2b]
        );
        let sha1_key = password_to_key(AuthProtocol::Sha1, "maplesyrup", &engine_id);
        assert_eq!(
            sha1_key,
            vec![
                0x66,0x95,0xfe,0xbc,0x92,0x88,0xe3,0x62,0x82,0x23,
                0x5f,0xc7,0x15,0x1f,0x12,0x84,0x97,0xb3,0x8f,0x3f
            ]
        );
    }

    #[tokio::test]
    async fn snmpv3_authpriv_discovery_get_and_table_walk() {
        let agent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = agent.local_addr().unwrap().port();
        let creds = SnmpCredentials {
            version: SnmpVersion::V3,
            community: String::new(),
            username: "netops-v3".into(),
            security_level: SecurityLevel::AuthPriv,
            auth_protocol: AuthProtocol::Sha256,
            auth_password: "auth-secret-passphrase".into(),
            priv_protocol: PrivProtocol::Aes128,
            priv_password: "priv-secret-passphrase".into(),
            context_name: String::new(),
        };
        let agent_creds = creds.clone();
        let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x7f, 0x00, 0x00, 0x01];
        let mib: Vec<(Vec<u32>, SnmpValue)> = vec![
            (vec![1,3,6,1,2,1,1,1,0], SnmpValue::OctetString(b"RustPing V3 Switch".to_vec())),
            (vec![1,3,6,1,2,1,1,5,0], SnmpValue::OctetString(b"core-sw-01".to_vec())),
            (vec![1,3,6,1,2,1,2,2,1,2,1], SnmpValue::OctetString(b"eth0-uplink".to_vec())),
            (vec![1,3,6,1,2,1,2,2,1,2,2], SnmpValue::OctetString(b"eth1-dmz".to_vec())),
            (vec![1,3,6,1,2,1,2,2,1,5,1], SnmpValue::Unsigned32(1_000_000_000)),
            (vec![1,3,6,1,2,1,2,2,1,8,1], SnmpValue::Integer(1)),
            (vec![1,3,6,1,2,1,2,2,1,10,1], SnmpValue::Counter64(5_000_000)),
        ];

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let auth_k = password_to_key(agent_creds.auth_protocol, &agent_creds.auth_password, &engine_id);
            let priv_k = priv_key_from_password(
                agent_creds.auth_protocol,
                agent_creds.priv_protocol,
                &agent_creds.priv_password,
                &engine_id,
            );
            while let Ok((n, peer)) = agent.recv_from(&mut buf).await {
                if let Ok(req) = decode_v3_message(&buf[..n], Some(&agent_creds)) {
                    if req.engine_id.is_empty() {
                        let rpt = encode_response_varbinds(
                            0xA8,
                            req.pdu.request_id,
                            &[(vec![1,3,6,1,6,3,15,1,1,4,0], SnmpValue::Counter32(1))],
                        );
                        let pkt = encode_v3_message(
                            req.msg_id,
                            0x00,
                            &engine_id,
                            4,
                            1200,
                            "",
                            AuthProtocol::None,
                            &[],
                            PrivProtocol::None,
                            &[],
                            "",
                            &rpt,
                        );
                        let _ = agent.send_to(&pkt, peer).await;
                        continue;
                    }
                    let mut resp_vbs = Vec::new();
                    for (oid, _) in &req.pdu.varbinds {
                        if req.pdu.pdu_tag == 0xA0 {
                            if let Some((k, v)) = mib.iter().find(|(k, _)| k == oid) {
                                resp_vbs.push((k.clone(), v.clone()));
                            }
                        } else if req.pdu.pdu_tag == 0xA1 {
                            if let Some((k, v)) = mib.iter().find(|(k, _)| k > oid) {
                                resp_vbs.push((k.clone(), v.clone()));
                            } else {
                                resp_vbs.push((oid.clone(), SnmpValue::EndOfMibView));
                            }
                        }
                    }
                    let resp_pdu = encode_response_varbinds(0xA2, req.pdu.request_id, &resp_vbs);
                    let pkt = encode_v3_message(
                        req.msg_id,
                        0x07,
                        &engine_id,
                        4,
                        1200,
                        &agent_creds.username,
                        agent_creds.auth_protocol,
                        &auth_k,
                        agent_creds.priv_protocol,
                        &priv_k,
                        "",
                        &resp_pdu,
                    );
                    let _ = agent.send_to(&pkt, peer).await;
                }
            }
        });

        let inv = discover_snmp_inventory("127.0.0.1", port, &creds)
            .await
            .unwrap();
        assert_eq!(inv.sys_descr, "RustPing V3 Switch");
        assert_eq!(inv.sys_name, "core-sw-01");
        assert_eq!(inv.interfaces.len(), 2);
        assert_eq!(inv.interfaces[0].name, "eth0-uplink");
        assert_eq!(inv.interfaces[0].speed_mbps, 1000);
        assert_eq!(inv.interfaces[0].oper_status, "up");
    }
}
