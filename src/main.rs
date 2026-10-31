//! black-box — генератор паролей, крипто-ключей и зашифрованное хранилище.
//! Консольный инструмент: Solana/BTC/ETH ключи, конвертация форматов, память (vault).

mod bip32;
mod convert;
#[allow(dead_code)]
mod menu;
mod password;
mod ssh;
#[allow(dead_code)]
mod tui;
mod vault;
mod wallet;
mod wordlist;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use colored::Colorize;

#[derive(Parser)]
#[command(
    name = "blackbox",
    version,
    about = "🖤  black-box — интерактивный менеджер паролей, ключей и SSH-доступа",
    long_about = "🖤  black-box — без аргументов открывается ИНТЕРАКТИВНОЕ меню (основной режим):\n\
       \x20 blackbox        ← пароли, кошельки, SSH-ключи, хранилище — всё через вопросы\n\n\
       В меню:\n\
       • пароли и passphrase (для браузера и личных нужд)\n\
       • крипто-ключи Solana / Bitcoin / Ethereum (можно из мнемоники)\n\
       • SSH-ключи ed25519 для доступа на серверы\n\
       • конвертер приватников: base58, hex, bytes (id.json), base64, WIF, адреса\n\
       • зашифрованное хранилище-память ~/.blackbox (секреты спрашиваются скрытно)\n\n\
       Для скриптов эквивалентны параметры:\n\
       \x20 blackbox pw gen 24\n\
       \x20 blackbox gen sol --n 3 --save mykeys\n\
       \x20 blackbox gen ssh --name myvps --out ~/.ssh/keys/myvps.pk --save vps\n\
       \x20 blackbox key <приватник>\n\
       \\x20 blackbox store ls\\n\
       \\x20 blackbox --vault team store ls   # именованное хранилище\\n\
       \\x20 blackbox store recover            # забыл пароль: мнемоника\\n"
)]
struct Cli {
    /// Имя хранилища (файл vaults/<имя>.blk); по умолчанию personal
    #[arg(
        long,
        global = true,
        default_value = "personal",
        env = "BLACKBOX_VAULT",
        value_name = "NAME"
    )]
    vault: String,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Генерация обычных паролей (для браузера, почты и т.п.)
    Pw {
        #[command(subcommand)]
        action: PwAction,
    },
    /// Генерация крипто-ключей: sol | btc | eth | ssh | key
    Gen {
        #[command(subcommand)]
        coin: GenAction,
    },
    /// Конвертер приватника: показать ключ во всех форматах (base58, hex, bytes, base64, WIF, адреса)
    Key {
        /// Ключ: hex / base58 / base64 / JSON-массив байт / "aa:bb:.." / мнемоника (несколько слов)
        secret: Vec<String>,
        /// Целевая валюта: auto | sol | btc | eth
        #[arg(long, default_value = "auto")]
        coin: String,
        /// Фильтр вывода: all | base58 | hex | bytes | base64 | wif | address
        #[arg(long, default_value = "all")]
        to: String,
        /// Сохранить результат в хранилище под именем
        #[arg(long, value_name = "NAME")]
        save: Option<String>,
        /// Комментарий к записи в хранилище
        #[arg(long, default_value = "")]
        note: String,
        /// Прочитать ключ из stdin (не виден в ps и истории shell)
        #[arg(long)]
        stdin: bool,
    },
    /// Список хранилищ (файлы vaults/*.blk) и их пути
    Vaults,
    /// Зашифрованное хранилище (~/.blackbox) — память для паролей и ключей
    Store {
        #[command(subcommand)]
        action: StoreAction,
    },
    /// Вывести completion-скрипт для оболочки (bash | zsh | fish)
    Completions { shell: String },
    /// Диагностика окружения (vault, буфер обмена и т.д.)
    Doctor,
}

#[derive(Subcommand)]
enum PwAction {
    /// Сгенерировать пароль(ы)
    Gen {
        /// Длина пароля
        #[arg(default_value_t = 20)]
        len: usize,
        /// Сколько паролей сгенерировать
        #[arg(short, long, default_value_t = 1)]
        n: usize,
        /// Без спецсимволов
        #[arg(long)]
        no_symbols: bool,
        /// Без цифр
        #[arg(long)]
        no_digits: bool,
        /// Без заглавных букв
        #[arg(long)]
        no_upper: bool,
        /// Passphrase-режим: N случайных слов из списка BIP39
        #[arg(long, value_name = "WORDS")]
        words: Option<usize>,
        /// Разделитель для passphrase
        #[arg(long, default_value = "-")]
        sep: String,
        /// Скопировать в буфер обмена
        #[arg(short, long)]
        copy: bool,
        /// Сохранить в хранилище под именем
        #[arg(long, value_name = "NAME")]
        save: Option<String>,
    },
    /// Оценить надёжность пароля (энтропия)
    Check {
        /// Пароль (если не указать — спросит скрытно)
        pass: Option<String>,
    },
}

#[derive(clap::Args)]
struct GenOpts {
    /// Сколько кошельков сгенерировать
    #[arg(short, long, default_value_t = 1)]
    n: usize,
    /// Сгенерировать BIP39-мнемонику и кошельки из неё (индексы 0..n)
    #[arg(long)]
    mnemonic: bool,
    /// Количество слов мнемоники: 12 | 15 | 18 | 21 | 24
    #[arg(long, default_value_t = 12, value_name = "WORDS")]
    strength: usize,
    /// Свой путь деривации, напр. m/44'/501'/0'/0'
    #[arg(long, value_name = "PATH")]
    path: Option<String>,
    /// Сохранить в хранилище (имя-префикс: будут name-1, name-2, ...)
    #[arg(long, value_name = "NAME")]
    save: Option<String>,
    /// Комментарий к записи в хранилище (что это и зачем)
    #[arg(long, default_value = "")]
    note: String,
    /// Только мнемоника (без ключей)
    #[arg(long)]
    only_mnemonic: bool,
}

#[derive(clap::Args)]
struct SshOpts {
    /// Сколько ключей сгенерировать
    #[arg(short, long, default_value_t = 1)]
    n: usize,
    /// Имя/комментарий (сервер, назначение) — в публичном ключе и именах записей
    #[arg(long, default_value = "blackbox")]
    name: String,
    /// Записать приватный ключ в файл (+ .pub). Существующий файл не перезаписывается
    #[arg(long, value_name = "PATH")]
    out: Option<String>,
    /// Сохранить в хранилище (имя или префикс: name, name-2, ...)
    #[arg(long, value_name = "NAME")]
    save: Option<String>,
    /// Комментарий к записи в хранилище
    #[arg(long, default_value = "")]
    note: String,
    /// Скопировать публичный ключ в буфер обмена (для authorized_keys)
    #[arg(short, long)]
    copy: bool,
}

#[derive(Subcommand)]
enum GenAction {
    /// Solana (ed25519): pubkey, секрет base58, seed, id.json
    Sol(GenOpts),
    /// Bitcoin: WIF, адрес Legacy (P2PKH) и SegWit (P2WPKH)
    Btc(GenOpts),
    /// Ethereum: приватник + адрес с EIP-55 checksum
    Eth(GenOpts),
    /// SSH-ключи (ed25519): PEM-файлы для ~/.ssh и/или сохранение в хранилище
    Ssh(SshOpts),
    /// Просто случайные байты (seed/секрет) во всех форматах
    Key {
        /// Длина в байтах
        #[arg(long, default_value_t = 32)]
        len: usize,
        /// Сохранить в хранилище под именем
        #[arg(long, value_name = "NAME")]
        save: Option<String>,
        /// Комментарий к записи в хранилище
        #[arg(long, default_value = "")]
        note: String,
    },
}

#[derive(Subcommand)]
enum StoreAction {
    /// Инициализировать хранилище (создать мастер-пароль)
    Init {
        /// Подсказка к паролю (хранится открыто рядом с хранилищем)
        #[arg(long, value_name = "TEXT")]
        hint: Option<String>,
        /// Не создавать мнемонику восстановления
        #[arg(long)]
        no_recovery: bool,
    },
    /// Восстановить доступ по мнемонике (задать новый пароль)
    Recover,
    /// Показать или задать подсказку к паролю
    Hint {
        /// Задать новую подсказку (пусто = удалить)
        #[arg(long, value_name = "TEXT")]
        set: Option<String>,
    },
    /// Добавить запись (секрет спросит скрыто, если не передан)
    Add {
        /// Имя записи
        name: String,
        /// Тип: password | sol | btc | eth | ssh | note | key
        #[arg(long, default_value = "password")]
        kind: String,
        /// Значение секрета (если не указан — спросит)
        #[arg(long)]
        secret: Option<String>,
        /// Сгенерировать пароль и сохранить
        #[arg(long)]
        generate: bool,
        /// Длина генерируемого пароля
        #[arg(long, default_value_t = 20)]
        len: usize,
        /// Заметка (не секрет)
        #[arg(long, default_value = "")]
        note: String,
        /// Прочитать секрет из stdin (не виден в ps и истории shell)
        #[arg(long)]
        secret_stdin: bool,
    },
    /// Список записей
    Ls,
    /// Показать запись (без --reveal секрет скрыт)
    Get {
        name: String,
        /// Показать секрет в открытом виде
        #[arg(long)]
        reveal: bool,
        /// Скопировать секрет в буфер обмена
        #[arg(short, long)]
        copy: bool,
    },
    /// Удалить запись
    Rm {
        name: String,
        /// Без подтверждения
        #[arg(long)]
        yes: bool,
    },
    /// Поиск по имени / заметке / типу
    Search { query: String },
    /// Экспорт всего хранилища в JSON (ВНИМАНИЕ: в открытом виде)
    Export {
        /// Включить секреты
        #[arg(long)]
        with_secrets: bool,
    },
    /// Бэкап файла хранилища (хранится 10 последних)
    Backup,
    /// Сменить мастер-пароль
    Passwd,
}

fn main() {
    let cli = Cli::parse();
    if !vault::valid_name(&cli.vault) {
        eprintln!(
            "{}",
            "✗ имя хранилища: только буквы, цифры, - и _ (до 40 символов)".red()
        );
        std::process::exit(2);
    }
    std::env::set_var("BLACKBOX_VAULT", &cli.vault);
    let res = match cli.command {
        None => tui::run(),
        Some(Command::Pw { action }) => cmd_pw(action),
        Some(Command::Gen { coin }) => cmd_gen(coin),
        Some(Command::Key {
            secret,
            coin,
            to,
            save,
            note,
            stdin,
        }) => cmd_key(&secret.join(" "), &coin, &to, save, &note, stdin),
        Some(Command::Vaults) => vault::print_vaults(),
        Some(Command::Store { action }) => cmd_store(action),
        Some(Command::Completions { shell }) => cmd_completions(&shell),
        Some(Command::Doctor) => cmd_doctor(),
    };
    if let Err(e) = res {
        eprintln!("{} {:#}", "✗ ошибка:".red().bold(), e);
        std::process::exit(1);
    }
}

// ─────────────────────────── pw ───────────────────────────

fn cmd_pw(action: PwAction) -> Result<()> {
    use password::*;
    match action {
        PwAction::Gen {
            len,
            n,
            no_symbols,
            no_digits,
            no_upper,
            words,
            sep,
            copy,
            save,
        } => {
            let opts = PwOpts {
                len,
                lower: true,
                upper: !no_upper,
                digits: !no_digits,
                symbols: !no_symbols,
            };
            let mut last = String::new();
            let mut saved_names: Vec<String> = Vec::new();
            for i in 0..n {
                let (pass, kind) = match words {
                    Some(w) => (generate_passphrase(w, &sep)?, "passphrase"),
                    None => (generate(&opts)?, "password"),
                };
                if i == 0 {
                    match words {
                        Some(w) => println!(
                            "{}",
                            format!(
                                "  энтропия ≈ {:.0} бит — надёжно ✓",
                                passphrase_entropy_bits(w)
                            )
                            .dimmed()
                        ),
                        None => println!(
                            "{}",
                            format!("  энтропия ≈ {:.0} бит — надёжно ✓", entropy_bits(&opts))
                                .dimmed()
                        ),
                    }
                }
                println!("{}", pass.bold().white());
                last = pass.clone();
                if let Some(name) = &save {
                    let entry_name = if n > 1 {
                        format!("{name}-{}", i + 1)
                    } else {
                        name.clone()
                    };
                    vault::add_entry(&entry_name, kind, &pass, &[])?;
                    saved_names.push(entry_name);
                }
                if i + 1 < n {
                    println!();
                }
            }
            if copy {
                clipboard_copy(&last)?;
            }
            if !saved_names.is_empty() {
                eprintln!(
                    "{}",
                    format!(
                        "  💾 сохранено в хранилище: {} — смотреть: blackbox store ls",
                        saved_names.join(", ")
                    )
                    .dimmed()
                );
            }
            Ok(())
        }
        PwAction::Check { pass } => {
            let p = match pass {
                Some(p) => p,
                None => rpassword::prompt_password("Пароль: ")?,
            };
            let bits = estimate_entropy(&p);
            let verdict = if bits < 40.0 {
                "слабый ✗".red()
            } else if bits < 70.0 {
                "средний ~".yellow()
            } else {
                "надёжный ✓".green()
            };
            println!("  энтропия ≈ {:.1} бит — {}", bits, verdict.bold());
            Ok(())
        }
    }
}

// ─────────────────────────── gen ───────────────────────────

fn cmd_gen(action: GenAction) -> Result<()> {
    match action {
        GenAction::Sol(o) => wallet::generate("sol", o)?,
        GenAction::Btc(o) => wallet::generate("btc", o)?,
        GenAction::Eth(o) => wallet::generate("eth", o)?,
        GenAction::Ssh(o) => ssh::cmd_ssh(o)?,
        GenAction::Key { len, save, note } => wallet::generate_raw_key(len, save, note)?,
    }
    Ok(())
}

// ─────────────────────────── key ───────────────────────────

fn cmd_key(
    input: &str,
    coin: &str,
    to: &str,
    save: Option<String>,
    note: &str,
    from_stdin: bool,
) -> Result<()> {
    let owned;
    let input = if from_stdin {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
        owned = buf.trim().to_string();
        owned.as_str()
    } else {
        input
    };
    if input.trim().is_empty() {
        anyhow::bail!("укажите ключ: blackbox key <hex|base58|base64|[байты]|мнемоника>");
    }
    if !from_stdin {
        eprintln!(
            "{}",
            "  ⚠ ключ передан аргументом — он остался в истории shell. Для приватных сценариев используй store add (спрошу скрыто) или очисти историю".dimmed()
        );
    }
    let w = convert::inspect(input.trim(), coin)?;
    convert::print_wallet(&w, to);
    if let Some(name) = save {
        let mut fields = w.fields.clone();
        if !note.trim().is_empty() {
            fields.push(("note".to_string(), note.trim().to_string()));
        }
        vault::add_entry(&name, &w.kind, &w.secret, &fields)?;
        eprintln!("{}", format!("  💾 сохранено в хранилище: {name}").dimmed());
    }
    Ok(())
}

// ─────────────────────────── store ───────────────────────────

fn cmd_store(action: StoreAction) -> Result<()> {
    match action {
        StoreAction::Init { hint, no_recovery } => vault::init(hint, !no_recovery)?,
        StoreAction::Recover => vault::recover()?,
        StoreAction::Hint { set } => match set {
            Some(text) => vault::set_hint(&text)?,
            None => match vault::hint()? {
                Some(h) => println!("{}", format!("  подсказка: {h}").dimmed()),
                None => println!("{}", "  подсказки нет".dimmed()),
            },
        },
        StoreAction::Add {
            name,
            kind,
            secret,
            generate,
            len,
            note,
            secret_stdin,
        } => {
            let secret = if generate {
                password::generate(&password::PwOpts {
                    len,
                    lower: true,
                    upper: true,
                    digits: true,
                    symbols: true,
                })?
            } else if secret_stdin {
                let mut buf = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                buf.trim_end_matches(['\n', '\r']).to_string()
            } else if let Some(s) = secret {
                eprintln!(
                    "{}",
                    "  ⚠ секрет передан аргументом (виден в истории shell и в списке процессов); лучше без --secret — спрошу скрыто".dimmed()
                );
                s
            } else {
                rpassword::prompt_password("Секрет (скрыто): ")?
            };
            vault::add_entry(&name, &kind, &secret, &[("note".to_string(), note)])?;
            println!("{}", "  ✓ сохранено".green());
        }
        StoreAction::Ls => vault::list()?,
        StoreAction::Get { name, reveal, copy } => vault::get(&name, reveal, copy)?,
        StoreAction::Rm { name, yes } => vault::remove(&name, yes)?,
        StoreAction::Search { query } => vault::search(&query)?,
        StoreAction::Export { with_secrets } => vault::export(with_secrets)?,
        StoreAction::Backup => vault::backup()?,
        StoreAction::Passwd => vault::change_master()?,
    }
    Ok(())
}

// ─────────────────────────── misc ───────────────────────────

fn cmd_completions(shell: &str) -> Result<()> {
    use clap_complete::Shell;
    let shell: Shell = shell
        .parse()
        .map_err(|_| anyhow::anyhow!("неизвестная оболочка: {shell} (bash | zsh | fish)"))?;
    clap_complete::generate(
        shell,
        &mut Cli::command(),
        "blackbox",
        &mut std::io::stdout(),
    );
    Ok(())
}

fn cmd_doctor() -> Result<()> {
    println!("{}", "🖤 black-box doctor".bold());
    println!("  ОС                 : {}", std::env::consts::OS);
    println!("  версия             : {}", env!("CARGO_PKG_VERSION"));
    let home = dirs::home_dir()
        .map(|h| h.display().to_string())
        .unwrap_or_default();
    println!("  дом                : {home}");
    let vpath = vault::vault_path();
    println!(
        "  хранилище          : {}",
        if vpath.exists() {
            "существует ✓".green().to_string()
        } else {
            "ещё не создано — `blackbox store init`"
                .yellow()
                .to_string()
        }
    );
    println!("  путь к хранилищу   : {}", vpath.display());
    println!(
        "  BLACKBOX_HOME      : {}",
        match std::env::var("BLACKBOX_HOME") {
            Ok(d) if !d.trim().is_empty() => format!("{d} (общий каталог)"),
            _ => "не задан (домашний каталог пользователя)".to_string(),
        }
    );
    println!(
        "  BLACKBOX_MASTER    : {}",
        if std::env::var("BLACKBOX_MASTER").is_ok() {
            "задан (подстановка без промпта)".to_string()
        } else {
            "не задан (мастер-пароль спрашивается)".to_string()
        }
    );
    println!(
        "  буфер обмена       : {}",
        if clipboard_available() {
            "доступен ✓".green().to_string()
        } else {
            "не найден (pbcopy / wl-copy / xclip / clip.exe)"
                .yellow()
                .to_string()
        }
    );
    println!();
    println!(
        "{}",
        "  Доступ отовсюду: установите бинарник в PATH:".dimmed()
    );
    println!(
        "{}",
        "    cargo install --path .   # из папки проекта".dimmed()
    );
    println!(
        "{}",
        "  затем `blackbox` доступен в любом терминале и любой папке.".dimmed()
    );
    Ok(())
}

/// Копирование в буфер обмена: macOS pbcopy; Linux wl-copy/xclip; Windows clip.exe.
fn clipboard_set(s: &str) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let candidates: [(&str, &[&str]); 5] = [
        ("pbcopy", &[]),                         // macOS
        ("wl-copy", &[]),                        // Wayland
        ("xclip", &["-selection", "clipboard"]), // X11
        ("clip.exe", &[]),                       // Windows
        ("termux-clipboard-set", &[]),           // Termux
    ];
    for (bin, args) in candidates {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            if let Some(mut si) = child.stdin.take() {
                si.write_all(s.as_bytes())?;
            }
            if child.wait()?.success() {
                return Ok(());
            }
        }
    }
    anyhow::bail!(
        "не найден рабочий инструмент буфера обмена (pbcopy / wl-copy / xclip / clip.exe)"
    )
}

/// Копирование секрета + автоочистка буфера через 30 с (секрет не должен жить в clipboard вечно).
pub fn clipboard_copy(s: &str) -> Result<()> {
    clipboard_set(s)?;
    eprintln!(
        "{}",
        "  📋 скопировано в буфер обмена (автоочистка через 30 с)".cyan()
    );
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(30));
        let _ = clipboard_set("");
    });
    Ok(())
}

fn clipboard_available() -> bool {
    use std::process::{Command, Stdio};
    [
        "pbcopy",
        "wl-copy",
        "xclip",
        "clip.exe",
        "termux-clipboard-set",
    ]
    .iter()
    .any(|bin| {
        Command::new(bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|mut c| {
                let _ = c.wait();
                true
            })
            .unwrap_or(false)
    })
}
