//! Интерактивный режим: меню вместо параметров.
//! `blackbox` без аргументов → меню; субкоманды остаются для скриптов.

use crate::{
    cmd_doctor, cmd_gen, cmd_pw, convert, password, vault, wallet, GenAction, GenOpts, PwAction,
    SshOpts,
};
use anyhow::Result;
use colored::Colorize;
use std::io::Write;
use std::path::PathBuf;

// ───────────────────────── ввод ─────────────────────────

fn read_line(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => {
            println!("{}", "  (ввод закончился — выход) 👋".dimmed());
            std::process::exit(0); // Ctrl-D в интерактивном режиме
        }
        Ok(_) => Some(line.trim().to_string()),
    }
}

/// Строка; пустой ввод → default.
fn ask_text(label: &str, default: &str) -> String {
    let suffix = if default.is_empty() {
        String::new()
    } else {
        format!(" [{default}]")
    };
    read_line(&format!("  {label}{suffix}: ")).unwrap_or_default()
}

/// Число в диапазоне; пустой ввод → default; некорректное → default.
fn ask_num(label: &str, default: usize, min: usize, max: usize) -> usize {
    loop {
        let raw = ask_text(&format!("{label} ({min}–{max})"), &default.to_string());
        if raw.is_empty() {
            return default;
        }
        match raw.parse::<usize>() {
            Ok(v) if (min..=max).contains(&v) => return v,
            _ => println!(
                "{}",
                format!("    ? нужно число {min}–{max}").yellow().dimmed()
            ),
        }
    }
}

/// Да/нет (по умолчанию — нет).
fn ask_yes(label: &str) -> bool {
    let raw = ask_text(&format!("{label} (y/n)"), "n");
    matches!(raw.to_lowercase().as_str(), "y" | "д" | "да" | "yes")
}

/// Скрытый ввод (секреты, мастер-пароли). Если TTY недоступен (pipe) — видимый ввод с предупреждением.
fn ask_secret(label: &str) -> Result<String> {
    match rpassword::prompt_password(format!("  {label}: ")) {
        Ok(s) => Ok(s),
        Err(_) => {
            println!(
                "{}",
                "  ⚠ нет терминала для скрытого ввода — значение будет видно при наборе".yellow()
            );
            Ok(read_line(&format!("  {label}: ")).unwrap_or_default())
        }
    }
}

/// Строка с раскрытием `~/…` через домашний каталог.
fn expand_tilde(s: &str) -> PathBuf {
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
        dirs::home_dir()
            .map(|h| h.join(rest))
            .unwrap_or_else(|| PathBuf::from(s))
    } else {
        PathBuf::from(s)
    }
}

// ───────────────────────── меню ─────────────────────────

fn print_menu(vault_exists: bool) {
    println!();
    println!(
        "{}",
        format!(
            "  🖤 black-box v{} — что делает?",
            env!("CARGO_PKG_VERSION")
        )
        .bold()
    );
    println!(
        "{}",
        format!(
            "  {}",
            if vault_exists {
                "хранилище: ~/.blackbox ✓"
            } else {
                "хранилище ещё не создано — при сохранении создадим и спросим мастер-пароль"
            }
        )
        .dimmed()
    );
    println!();
    let items: [(&str, &str); 6] = [
        ("1", "генерация пароля / passphrase"),
        ("2", "крипто-кошелёк: sol | btc | eth"),
        ("3", "ssh-ключ для доступа на сервер"),
        ("4", "случайный seed / секрет"),
        ("5", "конвертер приватника (форматы)"),
        ("d", "оценка надёжности пароля"),
    ];
    let items2: [(&str, &str); 6] = [
        ("6", "хранилище: список"),
        ("7", "хранилище: показать запись"),
        ("8", "хранилище: добавить запись"),
        ("9", "хранилище: удалить запись"),
        ("s", "хранилище: поиск"),
        ("e", "хранилище: экспорт JSON"),
    ];
    let items3: [(&str, &str); 3] = [
        ("m", "хранилище: сменить мастер-пароль"),
        ("i", "хранилище: диагностика (doctor)"),
        ("q", "выход"),
    ];
    for ((a, b), c) in items.iter().zip(items2).zip(items3) {
        println!(
            "  {:<3} {:<36} {:<3} {:<30} {:<3} {}",
            a.0, a.1, b.0, b.1, c.0, c.1
        );
    }
}

pub fn run() -> Result<()> {
    println!(
        "{}",
        "  (для скриптов есть и параметры: blackbox --help)".dimmed()
    );
    loop {
        let vault_exists = vault::vault_path().exists();
        print_menu(vault_exists);
        let Some(choice) = read_line("  ▸ ") else {
            println!("{}", "  пока 👋".dimmed());
            break;
        };
        let res = match choice.trim().to_lowercase().as_str() {
            "1" => flow_password(),
            "2" => flow_wallet(),
            "3" => flow_ssh(),
            "4" => flow_raw_seed(),
            "5" => flow_convert(),
            "d" => flow_check_password(),
            "6" => vault::list(),
            "7" => flow_store_get(),
            "8" => flow_store_add(),
            "9" => flow_store_rm(),
            "s" => flow_store_search(),
            "e" => flow_store_export(),
            "m" => vault::change_master(),
            "i" => cmd_doctor(),
            "q" => {
                println!("{}", "  пока 👋".dimmed());
                return Ok(());
            }
            "" => Ok(()),
            other => {
                println!("{}", format!("  ? неизвестное действие: {other}").yellow());
                Ok(())
            }
        };
        if let Err(e) = res {
            eprintln!("{}", format!("  ✗ {:#}", e).red());
        }
    }
    Ok(())
}

// ───────────────────────── генерация ─────────────────────────

fn flow_password() -> Result<()> {
    println!(
        "{}",
        "  режим: 1 — пароль (символы), 2 — passphrase (слова BIP39)".dimmed()
    );
    let mode = ask_text("режим (1/2)", "1");
    let n = ask_num("сколько", 1, 1, 10);
    let copy_or_save = match mode.as_str() {
        "2" => {
            let words = ask_num("слов passphrase", 4, 3, 8);
            let sep = ask_text("разделитель", "-");
            (words, sep)
        }
        _ => (0, "-".to_string()),
    };
    let (len, no_symbols, no_digits, no_upper) = if mode == "2" {
        (20, false, false, false)
    } else {
        let len = ask_num("длина", 20, 8, 128);
        let no_symbols = !ask_yes("спецсимволы?");
        let no_digits = !ask_yes("цифры?");
        let no_upper = !ask_yes("заглавные?");
        (len, no_symbols, no_digits, no_upper)
    };
    let save = {
        let s = ask_text(
            "сохранить в хранилище под именем (пусто = не сохранять)",
            "",
        );
        (!s.is_empty()).then_some(s)
    };
    let copy = save.is_none() && ask_yes("скопировать в буфер");
    cmd_pw(PwAction::Gen {
        len,
        n,
        no_symbols,
        no_digits,
        no_upper,
        words: if mode == "2" {
            Some(copy_or_save.0)
        } else {
            None
        },
        sep: copy_or_save.1,
        copy,
        save,
    })
}

fn flow_check_password() -> Result<()> {
    cmd_pw(PwAction::Check { pass: None })
}

fn flow_wallet() -> Result<()> {
    println!("{}", "  валюта: 1 — sol, 2 — btc, 3 — eth".dimmed());
    let coin = match ask_text("валюта (1/2/3)", "1").as_str() {
        "2" => "btc",
        "3" => "eth",
        _ => "sol",
    };
    let from_mnemonic = ask_yes("из BIP39-мнемоники? (n/no = из случайных байтов)");
    let strength = if from_mnemonic {
        loop {
            let s = ask_text("слов мнемоники (12|15|18|21|24)", "12");
            if matches!(s.as_str(), "12" | "15" | "18" | "21" | "24") {
                break s.parse().unwrap();
            }
            println!("{}", "    ? выбери 12, 15, 18, 21 или 24".yellow().dimmed());
        }
    } else {
        12
    };
    let n = ask_num("сколько кошельков", 1, 1, 10);
    let save = {
        let s = ask_text("сохранить в хранилище (имя-префикс, пусто = нет)", "");
        (!s.is_empty()).then_some(s)
    };
    let note = ask_text("комментарий к записи (пусто = нет)", "");
    let o = GenOpts {
        n,
        mnemonic: from_mnemonic,
        strength,
        path: None,
        save,
        note,
        only_mnemonic: false,
    };
    cmd_gen(match coin {
        "btc" => GenAction::Btc(o),
        "eth" => GenAction::Eth(o),
        _ => GenAction::Sol(o),
    })
}

fn flow_ssh() -> Result<()> {
    let name = ask_text("имя/назначение (сервер)", "myserver");
    let n = ask_num("сколько ключей", 1, 1, 10);
    println!(
        "{}",
        "  файл: путь для приватного ключа (+ .pub, права 0600, существующий не перезапишем)"
            .dimmed()
    );
    let def_out = format!("~/.ssh/blackbox_{name}");
    let out_raw = ask_text(
        &format!("путь файла (Enter = {def_out}, n = не сохранять файл)"),
        &def_out,
    );
    let out = if out_raw.is_empty() {
        Some(expand_tilde(&def_out).display().to_string())
    } else if matches!(out_raw.to_lowercase().as_str(), "n" | "нет") {
        None
    } else {
        Some(expand_tilde(&out_raw).display().to_string())
    };
    let save = if ask_yes("сохранить в хранилище (vault)?") {
        Some(ask_text("имя записи", &name))
    } else if out.is_none() {
        anyhow::bail!("нужно хотя бы одно: файл или хранилище — выбери одно");
    } else {
        None
    };
    let copy = ask_yes("скопировать публичный ключ (для authorized_keys)?");
    let note = ask_text("комментарий к записи (пусто = нет)", "");
    cmd_gen(GenAction::Ssh(SshOpts {
        n,
        name,
        out,
        save,
        note,
        copy,
    }))
}

fn flow_raw_seed() -> Result<()> {
    let len = ask_num("длина в байтах", 32, 16, 64);
    let save = {
        let s = ask_text("сохранить в хранилище под именем (пусто = нет)", "");
        (!s.is_empty()).then_some(s)
    };
    let note = ask_text("комментарий к записи (пусто = нет)", "");
    wallet::generate_raw_key(len, save, note)
}

fn flow_convert() -> Result<()> {
    println!(
        "{}",
        "  вставь приватник: hex / base58 / base64 / JSON-байты / \"aa:bb\" / мнемоника (спросим скрытно)".dimmed()
    );
    let input = ask_secret("приватник")?;
    if input.trim().is_empty() {
        anyhow::bail!("пустой ввод");
    }
    let w = convert::inspect(input.trim(), "auto")?;
    convert::print_wallet(&w, "all");
    if ask_yes("сохранить в хранилище?") {
        let name = ask_text("имя записи", "key");
        vault::add_entry(&name, &w.kind, &w.secret, &w.fields)?;
        println!("{}", format!("  💾 сохранено: {name}").dimmed());
    }
    Ok(())
}

// ───────────────────────── хранилище ─────────────────────────

fn flow_store_get() -> Result<()> {
    vault::list()?;
    let name = ask_text("имя записи", "");
    if name.is_empty() {
        return Ok(());
    }
    let reveal = ask_yes("показать секрет в открытом виде?");
    let copy = ask_yes("скопировать секрет в буфер?");
    vault::get(&name, reveal, copy)
}

fn flow_store_add() -> Result<()> {
    let name = ask_text("имя записи", "");
    if name.is_empty() {
        anyhow::bail!("имя обязательно");
    }
    let kind = ask_text("тип (password/sol/btc/eth/ssh/note/key)", "password");
    if ask_yes("сгенерировать пароль и сохранить его?") {
        let len = ask_num("длина пароля", 20, 8, 128);
        cmd_gen_secret_generate(&name, &kind, len)
    } else {
        let secret = ask_secret("секрет (скрыто)")?;
        let note = ask_text("заметка (не секрет)", "");
        vault::add_entry(&name, &kind, &secret, &[("note".to_string(), note)])?;
        println!("{}", "  ✓ сохранено".green());
        Ok(())
    }
}

fn cmd_gen_secret_generate(name: &str, kind: &str, len: usize) -> Result<()> {
    let secret = password::generate(&password::PwOpts {
        len,
        lower: true,
        upper: true,
        digits: true,
        symbols: true,
    })?;
    vault::add_entry(name, kind, &secret, &[])?;
    println!(
        "{}",
        "  ✓ пароль сгенерирован и сохранён (сам не показываем — store get)".green()
    );
    Ok(())
}

fn flow_store_rm() -> Result<()> {
    vault::list()?;
    let name = ask_text("какую запись удалить? (имя, пусто = отмена)", "");
    if name.is_empty() {
        return Ok(());
    }
    vault::remove(&name, false)
}

fn flow_store_search() -> Result<()> {
    let q = ask_text("что искать (имя/заметка/тип)", "");
    if q.is_empty() {
        return Ok(());
    }
    vault::search(&q)
}

fn flow_store_export() -> Result<()> {
    let secrets = ask_yes("включить секреты в экспорт? (в открытом виде!)");
    if secrets {
        println!(
            "{}",
            "  ⚠ экспорт с секретами — файл читается кем угодно; удали его сразу после использования".yellow()
        );
        let confirm = ask_text("точно? (y/n)", "n");
        if !matches!(confirm.to_lowercase().as_str(), "y" | "д" | "да") {
            return Ok(());
        }
    }
    vault::export(secrets)
}
