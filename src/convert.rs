//! Форматы ключей и конвертация: base58(+check), bech32, WIF, адреса BTC/ETH,
//! Solana-пары, авто-определение входного формата.

use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use colored::Colorize;
use sha2::{Digest, Sha256};

// ─────────────────────────── хэши ───────────────────────────

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::{Digest as _, Ripemd160};
    let mut h = Ripemd160::new();
    h.update(sha256(data));
    h.finalize().into()
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut k = Keccak::v256();
    let mut out = [0u8; 32];
    k.update(data);
    k.finalize(&mut out);
    out
}

// ─────────────────────────── base58 ───────────────────────────

pub fn b58(bytes: &[u8]) -> String {
    bs58::encode(bytes).into_string()
}

pub fn b58_dec(s: &str) -> Result<Vec<u8>> {
    bs58::decode(s.trim())
        .into_vec()
        .map_err(|e| anyhow!("base58: {e}"))
}

/// base58check (как в Bitcoin): payload + 4-байтный double-SHA256 checksum.
pub fn b58check(payload: &[u8]) -> String {
    let mut v = payload.to_vec();
    v.extend_from_slice(&sha256d(payload)[..4]);
    b58(&v)
}

pub fn b58check_dec(s: &str) -> Result<Vec<u8>> {
    let d = b58_dec(s)?;
    if d.len() < 5 {
        bail!("base58check: слишком коротко");
    }
    let (p, cs) = d.split_at(d.len() - 4);
    if &sha256d(p)[..4] != cs {
        bail!("base58check: неверный checksum");
    }
    Ok(p.to_vec())
}

// ─────────────────────────── bech32 (BIP173) ───────────────────────────

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v
}

fn bech32_checksum(hrp: &str, data: &[u8]) -> Vec<u8> {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let pm = polymod(&values) ^ 1; // constant 1 = bech32 (v0), не bech32m
    (0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8).collect()
}

fn convertbits(data: &[u8], from: u32, to: u32, pad: bool) -> Vec<u8> {
    let mut ret = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to) - 1;
    for &value in data {
        acc = (acc << from) | value as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad && bits > 0 {
        ret.push(((acc << (to - bits)) & maxv) as u8);
    }
    ret
}

/// SegWit-адрес (bech32, witness v0): hrp "bc" (mainnet) / "tb" (testnet).
pub fn segwit_addr(hrp: &str, witver: u8, program: &[u8]) -> String {
    let mut data = vec![witver << 4];
    data.extend(convertbits(program, 8, 5, true));
    data.extend(bech32_checksum(hrp, &data));
    let mut s = String::from(hrp);
    s.push('1');
    for d in data {
        s.push(CHARSET[d as usize] as char);
    }
    s
}

// ─────────────────────────── Bitcoin / Ethereum форматы ───────────────────────────

pub fn wif(priv32: &[u8; 32], mainnet: bool) -> String {
    let mut p = Vec::with_capacity(34);
    p.push(if mainnet { 0x80 } else { 0xEF });
    p.extend_from_slice(priv32);
    p.push(0x01); // compressed
    b58check(&p)
}

pub fn wif_decode(s: &str) -> Result<[u8; 32]> {
    let p = b58check_dec(s)?;
    if p[0] != 0x80 && p[0] != 0xEF {
        bail!("не WIF (версия 0x{:02x})", p[0]);
    }
    match p.len() {
        33 => {}
        34 if p[33] == 0x01 => {}
        _ => bail!("не WIF (длина payload {})", p.len() - 1),
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&p[1..33]);
    Ok(out)
}

pub fn p2pkh_addr(pubkey33: &[u8; 33], mainnet: bool) -> String {
    let mut p = vec![if mainnet { 0x00 } else { 0x6F }];
    p.extend_from_slice(&hash160(pubkey33));
    b58check(&p)
}

pub fn p2wpkh_addr(pubkey33: &[u8; 33], mainnet: bool) -> String {
    segwit_addr(if mainnet { "bc" } else { "tb" }, 0, &hash160(pubkey33))
}

/// Адрес Ethereum из uncompressed-публичного ключа (65 байт, начинается с 0x04), EIP-55.
pub fn eth_addr(pubkey65: &[u8]) -> String {
    let h = keccak256(&pubkey65[1..]);
    eip55(&h[12..])
}

pub fn eip55(addr20: &[u8]) -> String {
    let lower = hex::encode(addr20);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if nibble >= 8 {
            out.extend(c.to_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Публичные ключи secp256k1: (compressed 33, uncompressed 65).
pub fn secp_pubkeys(priv32: &[u8; 32]) -> Result<([u8; 33], [u8; 65])> {
    use secp256k1::global::SECP256K1;
    use secp256k1::SecretKey;
    let sk = SecretKey::from_slice(priv32)
        .map_err(|_| anyhow!("невалидный ключ secp256k1 (не в диапазоне порядка кривой)"))?;
    let pk = sk.public_key(SECP256K1);
    Ok((pk.serialize(), pk.serialize_uncompressed()))
}

pub fn is_valid_secp(priv32: &[u8; 32]) -> bool {
    secp_pubkeys(priv32).is_ok()
}

// ─────────────────────────── Solana (ed25519) ───────────────────────────

pub struct SolanaKey {
    pub seed: [u8; 32],
    pub pubkey: [u8; 32],
    pub secret64: [u8; 64],
}

pub fn solana_from_seed(seed: &[u8; 32]) -> SolanaKey {
    use ed25519_dalek::SigningKey;
    let sk = SigningKey::from_bytes(seed);
    let pubkey = sk.verifying_key().to_bytes();
    let mut secret64 = [0u8; 64];
    secret64[..32].copy_from_slice(seed);
    secret64[32..].copy_from_slice(&pubkey);
    SolanaKey {
        seed: *seed,
        pubkey,
        secret64,
    }
}

/// Solana-секрет = seed||pubkey (64 байта) — формат Phantom/solana-keygen.
pub fn solana_from_secret64(s: &[u8; 64]) -> Result<SolanaKey> {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&s[..32]);
    let k = solana_from_seed(&seed);
    if k.secret64 != *s {
        bail!("Solana-секрет неконсистентен: публичная часть не совпадает с seed");
    }
    Ok(k)
}

pub fn bytes_json(bytes: &[u8]) -> String {
    let v: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
    format!("[{}]", v.join(", "))
}

/// «Сырые» форматы одних и тех же байт.
pub fn raw_section(bytes: &[u8]) -> Vec<(String, String)> {
    vec![
        ("hex".into(), hex::encode(bytes)),
        ("hex (0x)".into(), format!("0x{}", hex::encode(bytes))),
        ("base58".into(), b58(bytes)),
        (
            "base64".into(),
            base64::engine::general_purpose::STANDARD.encode(bytes),
        ),
        ("bytes JSON".into(), bytes_json(bytes)),
    ]
}

// ─────────────────────────── Инспекция ключа ───────────────────────────

pub struct WalletInfo {
    pub kind: String,
    pub secret: String,
    pub summary: String,
    pub path: Option<String>,
    pub sections: Vec<(String, Vec<(String, String)>)>,
    pub fields: Vec<(String, String)>,
}

enum Classified {
    Bytes32([u8; 32]),
    Bytes64([u8; 64]),
    Wif([u8; 32]),
    Mnemonic(String),
}

fn by_len(v: Vec<u8>) -> Result<Classified> {
    match v.len() {
        32 => {
            let mut b = [0u8; 32];
            b.copy_from_slice(&v);
            Ok(Classified::Bytes32(b))
        }
        64 => {
            let mut b = [0u8; 64];
            b.copy_from_slice(&v);
            Ok(Classified::Bytes64(b))
        }
        n => bail!("получилось {n} байт — нужно 32 (seed/приватник) или 64 (Solana-секрет)"),
    }
}

fn classify(s: &str) -> Result<Classified> {
    let t = s.trim();

    // JSON-массив байт: [12, 34, ...]
    if t.starts_with('[') {
        let v: Vec<u8> = serde_json::from_str(t).map_err(|e| anyhow!("JSON-массив: {e}"))?;
        return by_len(v);
    }

    // hex через двоеточие: "9d:61:b1:..."
    if t.contains(':') && !t.contains(' ') {
        let mut v = Vec::new();
        for part in t.split(':') {
            if part.len() != 2 {
                bail!("hex через ':' должен быть парным (aa:bb:cc)");
            }
            v.push(u8::from_str_radix(part, 16).map_err(|_| anyhow!("hex-байт: {part}"))?);
        }
        return by_len(v);
    }

    // WIF (51 символ, начинается с 5/K/L) — до hex/base58
    if t.len() == 51 && t.starts_with(['5', 'K', 'L', '9']) {
        if let Ok(p) = wif_decode(t) {
            return Ok(Classified::Wif(p));
        }
    }

    // hex (с 0x или без)
    let h = t.strip_prefix("0x").unwrap_or(t);
    if (h.len() == 64 || h.len() == 128) && h.chars().all(|c| c.is_ascii_hexdigit()) {
        return by_len(hex::decode(h).unwrap());
    }

    // мнемоника (12..24 слова)
    let wc = t.split_whitespace().count();
    if (12..=24).contains(&wc) && wc.is_multiple_of(3) {
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, t).map_err(|_| {
            anyhow!(
                "похоже на мнемонику, но это невалидная BIP39-фраза (проверьте слова и checksum)"
            )
        })?;
        let _ = m;
        return Ok(Classified::Mnemonic(
            t.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        ));
    }

    // base58
    const B58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (30..=110).contains(&t.len()) && t.chars().all(|c| B58.contains(c)) {
        let v = b58_dec(t)?;
        if v.len() == 32 || v.len() == 64 {
            return by_len(v);
        }
    }

    // base64
    if t.len().is_multiple_of(4) && t.len() >= 44 {
        if let Ok(v) = base64::engine::general_purpose::STANDARD.decode(t) {
            if v.len() == 32 || v.len() == 64 {
                return by_len(v);
            }
        }
    }

    bail!("не удалось распознать формат. Принимаю: hex(64/128), 0x..., base58, base64, [байты], aa:bb:.. или BIP39-мнемонику")
}

fn btc_section(priv32: &[u8; 32]) -> Vec<(String, String)> {
    let mut f = vec![(
        "private key (hex)".into(),
        format!("0x{}", hex::encode(priv32)),
    )];
    match secp_pubkeys(priv32) {
        Ok((comp, unc)) => {
            f.push(("WIF (compressed)".into(), wif(priv32, true)));
            f.push(("адрес Legacy (P2PKH)".into(), p2pkh_addr(&comp, true)));
            f.push(("адрес SegWit (P2WPKH)".into(), p2wpkh_addr(&comp, true)));
            f.push(("pubkey (compressed)".into(), hex::encode(comp)));
            let _ = unc;
        }
        Err(e) => f.push(("secp256k1".into(), format!("⚠ {e}"))),
    }
    f
}

fn eth_section(priv32: &[u8; 32]) -> Vec<(String, String)> {
    let mut f = vec![(
        "private key (hex)".into(),
        format!("0x{}", hex::encode(priv32)),
    )];
    match secp_pubkeys(priv32) {
        Ok((_, unc)) => {
            f.push(("адрес (EIP-55)".into(), eth_addr(&unc)));
            f.push(("pubkey (uncompressed)".into(), hex::encode(unc)));
        }
        Err(e) => f.push(("secp256k1".into(), format!("⚠ {e}"))),
    }
    f
}

fn sol_section_from_seed(seed: &[u8; 32]) -> Vec<(String, String)> {
    let k = solana_from_seed(seed);
    vec![
        ("публичный ключ (base58)".into(), b58(&k.pubkey)),
        ("приватный ключ (base58, 64B)".into(), b58(&k.secret64)),
        ("seed (hex)".into(), hex::encode(k.seed)),
        ("seed (base58)".into(), b58(&k.seed)),
        ("id.json (Solana)".into(), bytes_json(&k.secret64)),
    ]
}

/// Главный вход инспектора: любой поддерживаемый формат → вся информация.
pub fn inspect(input: &str, coin: &str) -> Result<WalletInfo> {
    let coin = coin.to_lowercase();
    if !matches!(coin.as_str(), "auto" | "sol" | "btc" | "eth") {
        bail!("неизвестная валюта: {coin} (auto | sol | btc | eth)");
    }
    match classify(input)? {
        Classified::Bytes32(b) => info_from_seed32(&b, &coin, None),
        Classified::Bytes64(b) => {
            if matches!(coin.as_str(), "btc" | "eth") {
                bail!("64-байтный Solana-секрет не подходит для {coin} — нужен 32-байтный seed");
            }
            let k = solana_from_secret64(&b)?;
            let mut sections = vec![("RAW (64 байта)".to_string(), raw_section(&b))];
            sections.push((
                "SOLANA (ed25519)".to_string(),
                sol_section_from_seed(&k.seed),
            ));
            let fields: Vec<(String, String)> =
                sections.iter().flat_map(|(_, f)| f.clone()).collect();
            Ok(WalletInfo {
                kind: "sol".into(),
                secret: b58(&k.secret64),
                summary: b58(&k.pubkey),
                path: None,
                sections,
                fields,
            })
        }
        Classified::Wif(b) => info_from_seed32(
            &b,
            if coin == "auto" { "btc" } else { &coin },
            Some("вход: WIF"),
        ),
        Classified::Mnemonic(phrase) => {
            let m = bip39::Mnemonic::parse_in(bip39::Language::English, &phrase)?;
            let seed = m.to_seed("");
            let coins: Vec<&str> = if coin == "auto" {
                vec!["sol", "btc", "eth"]
            } else {
                vec![&coin]
            };
            let mut sections = Vec::new();
            let mut paths = Vec::new();
            let mut first = (String::new(), String::new()); // (kind, secret)
            for &c in &coins {
                let path_str = crate::bip32::default_path(c, 0);
                let xk = crate::bip32::derive_from_seed(
                    &seed,
                    &crate::bip32::parse_path(&path_str)?,
                    c,
                )?;
                paths.push(format!("{c}: {path_str}"));
                let f = match c {
                    "sol" => {
                        let f = sol_section_from_seed(&xk.secret);
                        first = ("sol".into(), f[1].1.clone());
                        f
                    }
                    "btc" => {
                        let f = btc_section(&xk.secret);
                        if first.0.is_empty() {
                            first = ("btc".into(), hex::encode(xk.secret));
                        }
                        f
                    }
                    _ => {
                        let f = eth_section(&xk.secret);
                        if first.0.is_empty() {
                            first = ("eth".into(), hex::encode(xk.secret));
                        }
                        f
                    }
                };
                sections.push((format!("{} • {path_str}", c.to_uppercase()), f));
            }
            let fields: Vec<(String, String)> =
                sections.iter().flat_map(|(_, f)| f.clone()).collect();
            Ok(WalletInfo {
                kind: if coin == "auto" {
                    "mnemonic".into()
                } else {
                    coin.clone()
                },
                secret: phrase,
                summary: paths.join("  |  "),
                path: Some(paths.join(", ")),
                sections,
                fields,
            })
        }
    }
}

/// 32-байтный seed/приватник → инфо по валюте (coin: auto|sol|btc|eth).
pub fn info_from_seed32(seed32: &[u8; 32], coin: &str, note: Option<&str>) -> Result<WalletInfo> {
    let mut sections = vec![("RAW (32 байта)".to_string(), raw_section(seed32))];
    let kind: String;
    let secret: String;
    let mut summary: String;

    match coin {
        "sol" => {
            let f = sol_section_from_seed(seed32);
            kind = "sol".into();
            secret = f[1].1.clone();
            summary = f[0].1.clone();
            sections.push(("SOLANA (ed25519)".to_string(), f));
        }
        "btc" => {
            let f = btc_section(seed32);
            kind = "btc".into();
            secret = hex::encode(seed32);
            summary = f
                .iter()
                .find(|(l, _)| l.contains("SegWit"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            sections.push(("BITCOIN (secp256k1)".to_string(), f));
        }
        "eth" => {
            let f = eth_section(seed32);
            kind = "eth".into();
            secret = hex::encode(seed32);
            summary = f
                .iter()
                .find(|(l, _)| l.contains("адрес"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            sections.push(("ETHEREUM (secp256k1)".to_string(), f));
        }
        _ => {
            kind = "generic".into();
            secret = hex::encode(seed32);
            if is_valid_secp(seed32) {
                let f = sol_section_from_seed(seed32);
                summary = f[0].1.clone();
                sections.push(("SOLANA (ed25519)".to_string(), f));
                sections.push(("BITCOIN (secp256k1)".to_string(), btc_section(seed32)));
                sections.push(("ETHEREUM (secp256k1)".to_string(), eth_section(seed32)));
            } else {
                summary = "вне диапазона secp256k1 — только сырые форматы".into();
            }
        }
    }
    if let Some(n) = note {
        summary = format!("{summary} ({n})");
    }
    let fields: Vec<(String, String)> = sections.iter().flat_map(|(_, f)| f.clone()).collect();
    Ok(WalletInfo {
        kind,
        secret,
        summary,
        path: None,
        sections,
        fields,
    })
}

/// Красивый вывод инспекции с фильтром `to` (all|base58|hex|bytes|base64|wif|address).
pub fn print_wallet(w: &WalletInfo, to: &str) {
    let to = to.to_lowercase();
    println!("{}", "━".repeat(60).bright_black());
    let mut head = format!("🔎 {} • {}", w.kind.to_uppercase(), w.summary);
    if head.len() > 76 {
        head = format!("🔎 {}", w.kind.to_uppercase());
        println!("{}", head.bold());
        println!("{}", w.summary.dimmed());
    } else {
        println!("{}", head.bold());
    }
    if let Some(p) = &w.path {
        println!("{}", format!("   путь: {p}").dimmed());
    }
    for (title, fields) in &w.sections {
        let shown: Vec<&(String, String)> = fields
            .iter()
            .filter(|(label, _)| {
                to == "all"
                    || label.to_lowercase().contains(&to)
                    || (to == "address"
                        && (label.contains("адрес") || label.to_lowercase().contains("addr")))
                    || (to == "bytes" && label.contains("JSON"))
            })
            .collect();
        if shown.is_empty() {
            continue;
        }
        println!("{}", format!("  ── {title} ──").yellow().bold());
        for (label, value) in shown {
            if value.len() <= 55 {
                println!("    {:<28} {}", label.dimmed(), value.white().bold());
            } else {
                println!("    {}", label.dimmed());
                println!("      {}", value.white().bold());
            }
        }
    }
    println!("{}", "━".repeat(60).bright_black());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wif_vector_privkey_one() {
        // приватный ключ = 1 → канонический WIF
        let mut k = [0u8; 32];
        k[31] = 1;
        assert_eq!(
            wif(&k, true),
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        );
        assert_eq!(
            wif_decode("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn").unwrap(),
            k
        );
    }

    #[test]
    fn bech32_vector() {
        // Канонический пример из BIP173
        let prog = hex::decode("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        assert_eq!(
            segwit_addr("bc", 0, &prog),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        );
    }

    #[test]
    fn eth_checksum_vector() {
        // privkey = 1 → известный адрес
        let mut k = [0u8; 32];
        k[31] = 1;
        let (_, unc) = secp_pubkeys(&k).unwrap();
        assert_eq!(eth_addr(&unc), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
    }

    #[test]
    fn empty_keccak() {
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn solana_rfc8032_seed() {
        // RFC 8032 test key →Solana-подобный pubkey
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let mut s = [0u8; 32];
        s.copy_from_slice(&seed);
        let k = solana_from_seed(&s);
        assert_eq!(
            hex::encode(k.pubkey),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }

    #[test]
    fn classify_roundtrip() {
        let hex64 = "0000000000000000000000000000000000000000000000000000000000000001";
        matches!(classify(hex64).unwrap(), Classified::Bytes32(_));
        let b58k = b58(&[7u8; 32]);
        matches!(classify(&b58k).unwrap(), Classified::Bytes32(_));
        let json = bytes_json(&[3u8; 64]);
        matches!(classify(&json).unwrap(), Classified::Bytes64(_));
    }
}
