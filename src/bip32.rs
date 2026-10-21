//! Деривация ключей: BIP32 (secp256k1, Bitcoin/Ethereum) и SLIP-0010 (ed25519, Solana).

use anyhow::{anyhow, Result};
use hmac::{Hmac, Mac};
use sha2::Sha512;

pub const HARDENED: u32 = 0x8000_0000;

#[derive(Clone, Copy, Debug)]
pub struct XKey {
    pub secret: [u8; 32],
    pub chain: [u8; 32],
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("hmac key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 64];
    res.copy_from_slice(&out);
    res
}

fn split64(i: &[u8; 64]) -> XKey {
    let mut secret = [0u8; 32];
    let mut chain = [0u8; 32];
    secret.copy_from_slice(&i[..32]);
    chain.copy_from_slice(&i[32..]);
    XKey { secret, chain }
}

/// Master-ключ BIP32 (secp256k1).
pub fn master_bip32(seed: &[u8]) -> XKey {
    split64(&hmac_sha512(b"Bitcoin seed", seed))
}

/// Master-ключ SLIP-0010 (ed25519) — используется Solana-кошельками.
pub fn master_slip10(seed: &[u8]) -> XKey {
    split64(&hmac_sha512(b"ed25519 seed", seed))
}

/// Парсит путь вида m/44'/501'/0'/0' (поддерживаются также h/H вместо ').
pub fn parse_path(s: &str) -> Result<Vec<u32>> {
    let s = s.trim();
    let mut out = Vec::new();
    for (i, part) in s.split('/').enumerate() {
        if i == 0 && (part == "m" || part == "M") {
            continue;
        }
        let (num, hard) = match part.chars().last() {
            Some('\'') | Some('h') | Some('H') => (&part[..part.len() - 1], true),
            _ => (part, false),
        };
        let n: u32 = num
            .parse()
            .map_err(|_| anyhow!("невалидный путь деривации: {s} (пример: m/44'/501'/0'/0')"))?;
        if n >= HARDENED {
            return Err(anyhow!("индекс слишком большой в пути: {s}"));
        }
        out.push(if hard { n | HARDENED } else { n });
    }
    Ok(out)
}

/// BIP32 CKDpriv по пути (secp256k1).
pub fn derive_bip32(root: XKey, path: &[u32]) -> Result<XKey> {
    use secp256k1::global::SECP256K1;
    use secp256k1::{Scalar, SecretKey};

    let mut cur = root;
    for &idx in path {
        let sk = SecretKey::from_slice(&cur.secret).map_err(|e| anyhow!("bip32: {e}"))?;
        let mut data: Vec<u8> = Vec::with_capacity(37);
        if idx & HARDENED != 0 {
            data.push(0u8);
            data.extend_from_slice(&cur.secret);
        } else {
            data.extend_from_slice(&sk.public_key(SECP256K1).serialize());
        }
        data.extend_from_slice(&idx.to_be_bytes());
        let i = hmac_sha512(&cur.chain, &data);
        let mut il = [0u8; 32];
        il.copy_from_slice(&i[..32]);
        let tweak = Scalar::from_be_bytes(il)
            .map_err(|_| anyhow!("невалидный дочерний ключ (IL ≥ n) — попробуйте другой индекс"))?;
        let child = sk
            .add_tweak(&tweak)
            .map_err(|e| anyhow!("bip32 child: {e}"))?;
        let mut chain = [0u8; 32];
        chain.copy_from_slice(&i[32..]);
        cur = XKey {
            secret: child.secret_bytes(),
            chain,
        };
    }
    Ok(cur)
}

/// SLIP-0010 CKDpriv (ed25519, только hardened — мягкие индексы hardened-ятся автоматически).
pub fn derive_slip10(root: XKey, path: &[u32]) -> Result<XKey> {
    let mut cur = root;
    for &idx in path {
        let idx = idx | HARDENED;
        let mut data: Vec<u8> = Vec::with_capacity(37);
        data.push(0u8);
        data.extend_from_slice(&cur.secret);
        data.extend_from_slice(&idx.to_be_bytes());
        let i = hmac_sha512(&cur.chain, &data);
        cur = split64(&i);
    }
    Ok(cur)
}

/// Полный путь: seed → master → child. coin: "sol" — ed25519, иначе secp256k1.
pub fn derive_from_seed(seed: &[u8], path: &[u32], coin: &str) -> Result<XKey> {
    if coin == "sol" {
        derive_slip10(master_slip10(seed), path)
    } else {
        derive_bip32(master_bip32(seed), path)
    }
}

/// Стандартные пути деривации по индексу кошелька.
pub fn default_path(coin: &str, index: usize) -> String {
    let i = index;
    match coin {
        "sol" => format!("m/44'/501'/{i}'/0'"),
        "btc" => format!("m/84'/0'/{i}'/0/0"),
        "eth" => format!("m/44'/60'/0'/0/{i}"),
        _ => "m/0".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_parsing() {
        let p = parse_path("m/44'/501'/0'/0'").unwrap();
        assert_eq!(p, vec![44 | HARDENED, 501 | HARDENED, HARDENED, HARDENED]);
        let p2 = parse_path("m/44h/0h/0'/0/0").unwrap();
        assert_eq!(p2.len(), 5);
        assert!(parse_path("m/abc").is_err());
    }

    #[test]
    fn bip32_master_vector() {
        // Классический BIP32 тест-вектор (seed 000102...0f)
        let seed: Vec<u8> = (0u8..16).collect();
        let xk = master_bip32(&seed);
        assert_eq!(
            hex::encode(xk.secret),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        );
    }

    #[test]
    fn slip10_master_vector() {
        // SLIP-0010 тест-вектор #1 (seed 000102...0f, 16 байт)
        let seed: Vec<u8> = (0u8..16).collect();
        let xk = master_slip10(&seed);
        assert_eq!(
            hex::encode(xk.secret),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex::encode(xk.chain),
            "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"
        );
    }
}
