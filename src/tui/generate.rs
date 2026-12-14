use crate::{convert as formats, vault::Entry};
use anyhow::{ensure, Result};

pub(super) fn wallet(coin: &str, count: usize, mnemonic: bool, words: usize) -> Result<Entry> {
    ensure!(matches!(coin, "sol" | "btc" | "eth"), "неизвестная валюта");
    let count = count.clamp(1, 100);
    let mut entry = Entry {
        kind: coin.into(),
        ..Default::default()
    };
    let root = if mnemonic {
        ensure!(
            matches!(words, 12 | 15 | 18 | 21 | 24),
            "число слов: 12, 15, 18, 21 или 24"
        );
        let phrase = bip39::Mnemonic::generate(words)?;
        entry
            .fields
            .push(("🔑 мнемоника BIP39".into(), phrase.to_string()));
        Some(phrase.to_seed(""))
    } else {
        None
    };
    for i in 0..count {
        let info = crate::wallet::wallet_info(coin, i, root.as_ref(), None)?;
        // Основной секрет для копирования — первый ключ; все ключи есть в полях.
        if i == 0 {
            entry.secret = info.secret;
        }
        let prefix = if count > 1 {
            format!("[{}] ", i + 1)
        } else {
            String::new()
        };
        if let Some(path) = info.path {
            entry.fields.push((format!("{prefix}путь"), path));
        }
        for (label, value) in info.fields {
            entry.fields.push((format!("{prefix}{label}"), value));
        }
    }
    Ok(entry)
}

pub(super) fn seed(bytes: usize) -> Result<Entry> {
    ensure!((16..=64).contains(&bytes), "длина должна быть 16..=64 байт");
    let raw: Vec<u8> = (0..bytes).map(|_| rand::random()).collect();
    let fields = formats::raw_section(&raw);
    Ok(Entry {
        kind: "key".into(),
        secret: fields[0].1.clone(),
        fields,
        ..Default::default()
    })
}

pub(super) fn ssh(name: &str) -> Result<Entry> {
    let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("домашняя папка не найдена"))?;
    ssh_in(name, &home.join(".ssh/keys"))
}

fn ssh_in(name: &str, dir: &std::path::Path) -> Result<Entry> {
    ensure!(
        !matches!(name, "" | "." | "..")
            && name == name.trim()
            && !name.contains(['/', '\\', ':'])
            && !name.chars().any(char::is_control),
        "укажи имя SSH-ключа без пути и управляющих символов"
    );
    let pair = crate::ssh::generate(name);
    let path = dir.join(format!("{name}.pk"));
    let public = crate::ssh::write_pair(&path, &pair)?;
    Ok(Entry {
        kind: "ssh".into(),
        name: name.into(),
        secret: pair.private_pem,
        fields: vec![
            ("публичный ключ (authorized_keys)".into(), pair.public_line),
            ("отпечаток SHA256".into(), pair.fingerprint),
            ("файл ключа".into(), path.display().to_string()),
            ("публичный файл".into(), public.display().to_string()),
        ],
        ..Default::default()
    })
}

pub(super) fn convert(key: &str) -> Result<String> {
    use std::fmt::Write;
    ensure!(!key.trim().is_empty(), "введи ключ");
    let info = formats::inspect(key.trim(), "auto")?;
    let rule = "━".repeat(60);
    let head = format!("🔎 {}", info.kind.to_uppercase());
    let sep = if head.len() + " • ".len() + info.summary.len() > 76 {
        "\n"
    } else {
        " • "
    };
    let mut text = format!("{rule}\n{head}{sep}{}\n", info.summary);
    if let Some(path) = info.path {
        writeln!(text, "   путь: {path}")?;
    }
    for (title, fields) in info.sections {
        writeln!(text, "  ── {title} ──")?;
        for (label, value) in fields {
            if value.len() <= 55 {
                writeln!(text, "    {label:<28} {value}")?;
            } else {
                writeln!(text, "    {label}\n      {value}")?;
            }
        }
    }
    text.push_str(&rule);
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_only_exposes_public_wallet_fields() -> Result<()> {
        use crate::vault::is_sensitive_field;
        assert!(seed(32)?
            .fields
            .iter()
            .all(|(label, _)| is_sensitive_field(label)));
        for coin in ["sol", "btc", "eth"] {
            for (label, _) in wallet(coin, 2, true, 12)?.fields {
                let public = ["путь", "адрес", "публичный ключ", "pubkey"]
                    .iter()
                    .any(|part| label.contains(part));
                assert_eq!(is_sensitive_field(&label), !public, "{label}");
            }
        }
        Ok(())
    }

    #[test]
    fn ssh_rejects_unsafe_names() {
        for name in ["", "..", "../bad", "a/b", "a\\b", "bad\ncomment", "C:bad"] {
            assert!(ssh(name).is_err());
        }
    }

    #[test]
    fn ssh_pair_never_replaces_either_file() -> Result<()> {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("blackbox-{}", rand::random::<u64>()));
        fs::create_dir(&dir)?;
        let private = dir.join("test.pk");
        let public = dir.join("test.pk.pub");
        fs::write(&public, "keep")?;
        assert!(ssh_in("test", &dir).is_err());
        assert!(!private.exists() && fs::read_to_string(&public)? == "keep");
        fs::remove_file(&public)?;
        let entry = ssh_in("test", &dir)?;
        assert!(entry.kind == "ssh" && entry.secret == fs::read_to_string(&private)?);
        assert!(entry.fields[0].1 == fs::read_to_string(&public)?.trim_end());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(private.metadata()?.permissions().mode() & 0o777, 0o600);
        }
        fs::remove_file(&public)?;
        assert!(ssh_in("test", &dir).is_err());
        assert!(!public.exists() && entry.secret == fs::read_to_string(&private)?);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn conversion_preserves_sections_without_ansi() {
        let input = "01".repeat(32);
        let text = convert(&input).unwrap();
        assert!(!text.contains('\x1b'));
        let info = formats::inspect(&input, "auto").unwrap();
        assert!(text.contains(&info.summary));
        for (title, fields) in info.sections {
            assert!(text.contains(&title));
            for (label, value) in fields {
                assert!(text.contains(&label) && text.contains(&value));
            }
        }
        assert!(convert("").is_err());
    }

    #[test]
    fn wallets_preserve_formats_and_indexed_paths() {
        for coin in ["sol", "btc", "eth"] {
            let e = wallet(coin, 2, true, 12).unwrap();
            assert_eq!(e.kind, coin);
            let phrases: Vec<_> = e
                .fields
                .iter()
                .filter(|(l, _)| l.contains("мнемоника"))
                .collect();
            assert_eq!(phrases.len(), 1);
            let m = bip39::Mnemonic::parse(&phrases[0].1).unwrap();
            assert_eq!(m.word_count(), 12);
            let root = m.to_seed("");
            for i in 0..2 {
                let path = crate::bip32::default_path(coin, i);
                let key = crate::bip32::derive_from_seed(
                    &root,
                    &crate::bip32::parse_path(&path).unwrap(),
                    coin,
                )
                .unwrap();
                let info = formats::info_from_seed32(&key.secret, coin, None).unwrap();
                if i == 0 {
                    assert!(e.secret == info.secret);
                }
                let prefix = format!("[{}] ", i + 1);
                assert!(e.fields.contains(&(format!("{prefix}путь"), path)));
                for (label, value) in info.fields {
                    assert!(e.fields.contains(&(format!("{prefix}{label}"), value)));
                }
            }
            let single = wallet(coin, 1, false, 0).unwrap();
            assert!(single.fields == formats::inspect(&single.fields[0].1, coin).unwrap().fields);
        }
        assert!(wallet("auto", 1, false, 12).is_err());
        assert!(wallet("sol", 1, true, 13).is_err());
    }

    #[test]
    fn seed_preserves_all_raw_formats() {
        for len in [16, 32, 64] {
            let e = seed(len).unwrap();
            assert_eq!(e.kind, "key");
            let bytes = hex::decode(&e.secret).unwrap();
            assert_eq!(bytes.len(), len);
            assert!(e.fields == crate::convert::raw_section(&bytes));
        }
        assert!(seed(15).is_err() && seed(65).is_err());
    }
}
