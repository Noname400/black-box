//! Генерация кошельков: Solana / Bitcoin / Ethereum (+ сырые ключи) и сохранение в vault.

use crate::bip32;
use crate::convert;
use crate::vault;
use crate::GenOpts;
use anyhow::Result;
use colored::Colorize;

pub fn generate(coin: &str, opts: GenOpts) -> Result<()> {
    let n = opts.n.clamp(1, 100);
    let coin = coin.to_lowercase();

    // Мнемоника (по общому seed-дереву можно восстановить все кошельки)
    let mut phrase: Option<String> = None;
    let mut seed64: Option<[u8; 64]> = None;
    if opts.mnemonic || opts.only_mnemonic {
        if !matches!(opts.strength, 12 | 15 | 18 | 21 | 24) {
            anyhow::bail!("--strength должен быть 12 | 15 | 18 | 21 | 24");
        }
        let m = bip39::Mnemonic::generate(opts.strength)?;
        let p = m.to_string();
        seed64 = Some(m.to_seed(""));
        phrase = Some(p.clone());

        println!("{}", "━".repeat(62).bright_black());
        println!(
            "{}",
            format!(
                "  🔑 BIP39-мнемоника — слов: {}. Главный ключ от всех кошельков",
                opts.strength
            )
            .bold()
        );
        println!(
            "{}",
            "     Сохрани офлайн (бумага). Кто видит эти слова — тот владеет счетами!".yellow()
        );
        println!();
        let words: Vec<&str> = p.split_whitespace().collect();
        for (row, chunk) in words.chunks(4).enumerate() {
            let line: Vec<String> = chunk
                .iter()
                .enumerate()
                .map(|(j, w)| format!("{:>2}. {}", row * 4 + j + 1, w))
                .collect();
            println!("     {}", line.join("   "));
        }
        println!("{}", "━".repeat(62).bright_black());
        if opts.only_mnemonic {
            return Ok(());
        }
        println!();
    }

    let mut saved: Vec<String> = Vec::new();
    for i in 0..n {
        let info = wallet_info(&coin, i, seed64.as_ref(), opts.path.as_deref())?;
        if n > 1 {
            println!("{}", format!("  [{}/{}]", i + 1, n).dimmed());
        }
        convert::print_wallet(&info, "all");

        if let Some(base) = &opts.save {
            let name = if n > 1 {
                format!("{base}-{}", i + 1)
            } else {
                base.clone()
            };
            let mut fields = info.fields.clone();
            if let Some(p) = &phrase {
                fields.push(("🔑 мнемоника BIP39".to_string(), p.clone()));
            }
            if !opts.note.trim().is_empty() {
                fields.push(("note".to_string(), opts.note.trim().to_string()));
            }
            vault::add_entry(&name, &info.kind, &info.secret, &fields)?;
            saved.push(name);
        }
    }
    if !saved.is_empty() {
        eprintln!(
            "{}",
            format!(
                "  💾 сохранено в хранилище: {} — blackbox store get <имя> --reveal",
                saved.join(", ")
            )
            .dimmed()
        );
    }
    Ok(())
}

pub(crate) fn wallet_info(
    coin: &str,
    index: usize,
    seed: Option<&[u8; 64]>,
    path: Option<&str>,
) -> Result<convert::WalletInfo> {
    let (secret, path) = match seed {
        Some(seed) => {
            let path = path
                .map(str::to_owned)
                .unwrap_or_else(|| bip32::default_path(coin, index));
            let key = bip32::derive_from_seed(seed, &bip32::parse_path(&path)?, coin)?;
            (key.secret, Some(path))
        }
        None => (random_secret(coin)?, None),
    };
    let mut info = convert::info_from_seed32(&secret, coin, None)?;
    info.path = path;
    Ok(info)
}

fn random_secret(coin: &str) -> Result<[u8; 32]> {
    loop {
        let b: [u8; 32] = rand::random();
        if coin == "sol" || convert::is_valid_secp(&b) {
            return Ok(b);
        }
    }
}

/// Просто случайные байты во всех форматах (универсальный секрет/seed).
pub fn generate_raw_key(len: usize, save: Option<String>, note: String) -> Result<()> {
    if !(16..=64).contains(&len) {
        anyhow::bail!("длина должна быть 16..=64 байт");
    }
    let bytes: Vec<u8> = (0..len).map(|_| rand::random::<u8>()).collect();
    let fields = convert::raw_section(&bytes);
    println!("{}", "━".repeat(62).bright_black());
    println!("{}", format!("  🎲 случайный ключ — {len} байт").bold());
    for (label, value) in &fields {
        if value.len() <= 55 {
            println!("    {:<14} {}", label.dimmed(), value.white().bold());
        } else {
            println!("    {}", label.dimmed());
            println!("      {}", value.white().bold());
        }
    }
    println!("{}", "━".repeat(62).bright_black());
    if let Some(name) = save {
        let mut fields = fields.clone();
        if !note.trim().is_empty() {
            fields.push(("note".to_string(), note.trim().to_string()));
        }
        vault::add_entry(&name, "key", &fields[0].1, &fields)?;
        eprintln!("{}", format!("  💾 сохранено в хранилище: {name}").dimmed());
    }
    Ok(())
}
