//! Зашифрованное хранилище (~/.blackbox/vault.blk).
//! XChaCha20-Poly1305, ключ — Argon2id из мастер-пароля. Файл: MAGIC|VERSION|salt|nonce|ct.
//! Запись атомарная (tmp + fsync + rename); перед заменой — ротационные бэкапы vault.blk.bak1..3.
//! Формат v1 (Argon2 по дефолтам crate) читается; новая запись всегда v2 (усиленный Argon2id).

use anyhow::{anyhow, bail, Context, Result};
use chrono::Local;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

const MAGIC: &[u8; 4] = b"BLKX";
const VERSION: u8 = 2;

#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub secret: String,
    #[serde(default)]
    pub fields: Vec<(String, String)>,
    pub created: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Vault {
    pub version: u32,
    pub entries: Vec<Entry>,
}

/// Каталог хранилища: BLACKBOX_HOME (общий для всех) или ~/.blackbox.
pub fn vault_dir() -> PathBuf {
    if let Ok(d) = std::env::var("BLACKBOX_HOME") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    let home = dirs::home_dir().expect("no home dir");
    home.join(".blackbox")
}

pub fn vault_path() -> PathBuf {
    vault_dir().join("vault.blk")
}

/// Общий каталог (BLACKBOX_HOME) — файлы 0660, чтобы читал второй пользователь.
fn shared() -> bool {
    std::env::var("BLACKBOX_HOME")
        .map(|d| !d.trim().is_empty())
        .unwrap_or(false)
}

fn dir_ready() -> Result<()> {
    let p = vault_dir();
    std::fs::create_dir_all(&p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared() { 0o770 } else { 0o700 };
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode));
    }
    Ok(())
}

// ─────────────────── криптография ───────────────────

fn kdf(password: &str, salt: &[u8; 16], version: u8) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};
    let mut out = [0u8; 32];
    // v1 (legacy): параметры по дефолтам crate — чтобы старые vault читались.
    // v2: Argon2id 64 MiB, 3 итерации, 4 потока (рекомендация OWASP).
    let params: Params = if version <= 1 {
        Params::default()
    } else {
        Params::new(65_536, 3, 4, Some(32)).expect("argon2 params") // m=64 MiB, t=3, p=4
    };
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    a2.hash_password_into(password.as_bytes(), salt, &mut out)
        .expect("argon2 kdf");
    out
}

fn encrypt(vault: &Vault, password: &str) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
    use chacha20poly1305::XChaCha20Poly1305;
    use rand::RngCore;

    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = kdf(password, &salt, VERSION);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let plain = serde_json::to_vec(vault)?;
    let ct = cipher
        .encrypt(&nonce, plain.as_ref())
        .map_err(|_| anyhow!("шифрование не удалось"))?;
    let mut blob = Vec::with_capacity(45 + ct.len());
    blob.extend_from_slice(MAGIC);
    blob.push(VERSION);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(nonce.as_slice());
    blob.extend_from_slice(&ct);
    Ok(blob)
}

fn decrypt(blob: &[u8], password: &str) -> Result<Vault> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::XChaCha20Poly1305;

    if blob.len() < 45 || &blob[..4] != MAGIC {
        bail!("файл хранилища повреждён или не является black-box vault");
    }
    let file_version = blob[4];
    if file_version > VERSION {
        bail!(
            "неподдерживаемая версия хранилища: {} (ожидается ≤ {})",
            file_version,
            VERSION
        );
    }
    if file_version < VERSION {
        eprintln!(
            "{}",
            format!("  формат хранилища v{file_version} — будет обновлён до v{VERSION} при первой записи").dimmed()
        );
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[5..21]);
    let nonce = &blob[21..45];
    let ct = &blob[45..];
    let key = kdf(password, &salt, file_version);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let plain = cipher
        .decrypt(nonce.into(), ct)
        .map_err(|_| anyhow!("неверный мастер-пароль (или хранилище повреждено)"))?;
    Ok(serde_json::from_slice(&plain)?)
}

// ─────────────────── мастер-пароль ───────────────────

fn ask(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).context("не удалось прочитать ввод")
}

fn master_password() -> Result<String> {
    if let Ok(p) = std::env::var("BLACKBOX_MASTER") {
        return Ok(p);
    }
    ask("Мастер-пароль ~/.blackbox: ")
}

fn master_password_new() -> Result<String> {
    if let Ok(p) = std::env::var("BLACKBOX_MASTER") {
        eprintln!(
            "{}",
            "  ⚠ мастер-пароль взят из BLACKBOX_MASTER: он виден в окружении процесса — используй осознанно".dimmed()
        );
        return Ok(p);
    }
    loop {
        let a = ask("Новый мастер-пароль (мин. 8 символов): ")?;
        if a.len() < 8 {
            eprintln!("{}", "  слишком короткий — минимум 8 символов".yellow());
            continue;
        }
        let b = ask("Повторите мастер-пароль:               ")?;
        if a != b {
            eprintln!("{}", "  пароли не совпадают, попробуем ещё раз".yellow());
            continue;
        }
        return Ok(a);
    }
}

// ─────────────────── операции ───────────────────

fn load() -> Result<(Vault, String)> {
    let path = vault_path();
    if !path.exists() {
        let pw = master_password_new();
        eprintln!(
            "{}",
            "  ⚠ хранилище ещё не создано — задайте мастер-пароль (забыть = потерять всё)".yellow()
        );
        let pw = pw?;
        let v = Vault {
            version: 1,
            entries: vec![],
        };
        Ok((v, pw))
    } else {
        let blob = std::fs::read(&path)?;
        let pw = master_password()?;
        let v = decrypt(&blob, &pw)?;
        Ok((v, pw))
    }
}

/// Ротация резервных копий: vault.blk → bak1, bak1 → bak2, bak2 → bak3 (bak3 стирается).
fn rotate_backups(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    for k in (1..3).rev() {
        let from = path.with_extension(format!("blk.bak{k}"));
        let to = path.with_extension(format!("blk.bak{}", k + 1));
        if from.exists() {
            let _ = std::fs::rename(&from, to);
        }
    }
    std::fs::copy(path, path.with_extension("blk.bak1"))?;
    Ok(())
}

/// Атомарная запись: tmp-файл в той же директории → fsync → chmod 0600 → rename.
fn persist(vault: &Vault, password: &str) -> Result<()> {
    dir_ready()?;
    let blob = encrypt(vault, password)?;
    let path = vault_path();
    rotate_backups(&path)?;
    let tmp = path.with_extension("blk.tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&blob)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared() { 0o660 } else { 0o600 };
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Бэкап: копия зашифрованного vault.blk в <vault>/backups (хранится 10 последних).
/// Мастер-пароль не нужен — файл уже зашифрован тем же ключом.
pub fn backup() -> Result<()> {
    let path = vault_path();
    if !path.exists() {
        bail!("хранилище ещё не создано — сначала задай мастер-пароль: blackbox store init");
    }
    let dir = vault_dir().join("backups");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared() { 0o770 } else { 0o700 };
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    }
    let ts = Local::now().format("%Y%m%d-%H%M%S");
    let dst = dir.join(format!("vault-{ts}.blk"));
    std::fs::copy(&path, &dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared() { 0o660 } else { 0o600 };
        let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(mode));
    }
    // ротация: 10 последних
    let mut list: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().map(|e| e == "blk").unwrap_or(false))
        .collect();
    list.sort();
    while list.len() > 10 {
        if let Some(old) = list.first().cloned() {
            let _ = std::fs::remove_file(old);
            list.remove(0);
        }
    }
    println!(
        "{}",
        format!(
            "  ✓ зашифрованный бэкап: {} (мастер-пароль тот же)",
            dst.display()
        )
        .green()
    );
    Ok(())
}

fn new_id(vault: &Vault) -> String {
    loop {
        let r: u32 = rand::random();
        let id = format!("{:04x}", r & 0xffff);
        if !vault.entries.iter().any(|e| e.id == id) {
            return id;
        }
    }
}

/// Поля-секреты: приватники, сиды, форматы ключей — скрыты в get/export без reveal.
/// Публичные поля (адреса, публичные ключи) — открыты всегда.
fn is_sensitive_field(label: &str) -> bool {
    let l = label.to_lowercase();
    if l.contains("публичный") || l.contains("адрес") {
        return false;
    }
    [
        "мнемоник",
        "mnemonic",
        "секрет",
        "seed",
        "приватн",
        "private",
        "openssh",
        "wif",
        "hex",
        "base58",
        "base64",
        "bytes",
        "id.json",
    ]
    .iter()
    .any(|k| l.contains(k))
}

fn find(vault: &Vault, name: &str) -> Result<Vec<usize>> {
    let n = name.to_lowercase();
    let exact: Vec<usize> = vault
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.name.to_lowercase() == n)
        .map(|(i, _)| i)
        .collect();
    if !exact.is_empty() {
        return Ok(exact);
    }
    Ok(vault
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.name.to_lowercase().contains(&n))
        .map(|(i, _)| i)
        .collect())
}

fn pick(vault: &Vault, name: &str) -> Result<usize> {
    let idx = find(vault, name)?;
    match idx.len() {
        0 => bail!("запись «{name}» не найдена (см. blackbox store ls)"),
        1 => Ok(idx[0]),
        _ => {
            let names: Vec<&str> = idx
                .iter()
                .map(|&i| vault.entries[i].name.as_str())
                .collect();
            bail!("неоднозначно: {} — уточните имя", names.join(", "));
        }
    }
}

/// Инициализация хранилища.
pub fn init() -> Result<()> {
    if vault_path().exists() {
        eprintln!(
            "{}",
            format!(
                "  хранилище уже существует: {} (смена пароля: blackbox store passwd)",
                vault_path().display()
            )
            .yellow()
        );
        return Ok(());
    }
    let pw = master_password_new()?;
    persist(
        &Vault {
            version: 1,
            entries: vec![],
        },
        &pw,
    )?;
    println!(
        "{}",
        format!("  ✓ хранилище создано: {}", vault_path().display()).green()
    );
    println!(
        "{}",
        "  ⚠ мастер-пароль нигде не хранится — восстановить невозможно".dimmed()
    );
    println!(
        "{}",
        format!(
            "  перед каждой перезаписью создаётся резервная копия: {}.bak1…bak3",
            vault_path().display()
        )
        .dimmed()
    );
    Ok(())
}

/// Добавить запись (создаёт хранилище при первом использовании).
pub fn add_entry(name: &str, kind: &str, secret: &str, fields: &[(String, String)]) -> Result<()> {
    if secret.is_empty() {
        bail!("пустой секрет — нечего сохранять");
    }
    let (mut vault, pw) = load()?;
    if vault
        .entries
        .iter()
        .any(|e| e.name.to_lowercase() == name.to_lowercase())
    {
        bail!("запись «{name}» уже есть — удалите её: blackbox store rm {name}");
    }
    let fields: Vec<(String, String)> = fields
        .iter()
        .filter(|(l, v)| !v.is_empty() && !l.is_empty())
        .cloned()
        .collect();
    vault.entries.push(Entry {
        id: new_id(&vault),
        name: name.to_string(),
        kind: kind.to_string(),
        secret: secret.to_string(),
        fields,
        created: Local::now().format("%Y-%m-%d %H:%M").to_string(),
    });
    persist(&vault, &pw)?;
    Ok(())
}

pub fn list() -> Result<()> {
    let (vault, _) = load()?;
    if vault.entries.is_empty() {
        println!(
            "{}",
            "  хранилище пусто — добавь что-нибудь: blackbox store add gmail --generate".dimmed()
        );
        return Ok(());
    }
    println!(
        "  {:<6} {:<28} {:<10} {:<17} {}",
        "id".bold(),
        "имя".bold(),
        "тип".bold(),
        "создано".bold(),
        "сводка".bold()
    );
    for e in &vault.entries {
        let summary: String = e
            .fields
            .iter()
            .find(|(l, _)| l.contains("адрес") || l.contains("публичный"))
            .map(|(_, v)| v.chars().take(30).collect())
            .unwrap_or_else(|| {
                e.secret
                    .chars()
                    .take(2)
                    .chain(std::iter::repeat('•'))
                    .take(12)
                    .collect()
            });
        println!(
            "  {:<6} {:<28} {:<10} {:<17} {}",
            e.id,
            e.name,
            e.kind,
            e.created,
            summary.dimmed()
        );
    }
    println!(
        "{}",
        format!("  всего записей: {}", vault.entries.len()).dimmed()
    );
    Ok(())
}

pub fn get(name: &str, reveal: bool, copy: bool) -> Result<()> {
    let (vault, _) = load()?;
    let i = pick(&vault, name)?;
    let e = &vault.entries[i];
    println!("{}", format!("  {} • {}", e.name, e.kind).bold());
    println!("    {:<12} id: {}   создана: {}", "", e.id, e.created);
    for (label, value) in &e.fields {
        if is_sensitive_field(label) && !reveal {
            println!(
                "    {:<28} {} (--reveal чтобы показать)",
                label.dimmed(),
                "••••••••".dimmed()
            );
        } else {
            println!("    {:<28} {}", label.dimmed(), value.white());
        }
    }
    if reveal {
        println!("    {:<28} {}", "секрет".dimmed(), e.secret.white().bold());
    } else {
        println!(
            "    {:<28} {} (--reveal чтобы показать)",
            "секрет".dimmed(),
            "••••••••".dimmed()
        );
    }
    if copy {
        crate::clipboard_copy(&e.secret)?;
    }
    Ok(())
}

pub fn remove(name: &str, yes: bool) -> Result<()> {
    let (mut vault, pw) = load()?;
    let i = pick(&vault, name)?;
    if !yes {
        let e = &vault.entries[i];
        eprintln!(
            "{}",
            format!(
                "  ⚠ удалить «{}» (тип {}, от {})?",
                e.name, e.kind, e.created
            )
            .yellow()
        );
        print!("  подтвердить удаление? y/N: ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer)? == 0 || !answer.trim().eq_ignore_ascii_case("y")
        {
            println!("{}", "  удаление отменено".dimmed());
            return Ok(());
        }
    }
    let e = vault.entries.remove(i);
    persist(&vault, &pw)?;
    println!("{}", format!("  ✓ удалено: {}", e.name).green());
    Ok(())
}

pub fn search(query: &str) -> Result<()> {
    let (vault, _) = load()?;
    let q = query.to_lowercase();
    let hits: Vec<&Entry> = vault
        .entries
        .iter()
        .filter(|e| {
            e.name.to_lowercase().contains(&q)
                || e.kind.to_lowercase().contains(&q)
                || e.fields.iter().any(|(_, v)| v.to_lowercase().contains(&q))
        })
        .collect();
    if hits.is_empty() {
        println!("{}", format!("  по запросу «{query}» ничего нет").dimmed());
        return Ok(());
    }
    for e in hits {
        println!(
            "  {} {} ({}), от {}",
            "•".cyan(),
            e.name.bold(),
            e.kind,
            e.created
        );
    }
    Ok(())
}

pub fn export(with_secrets: bool) -> Result<()> {
    let (mut vault, _) = load()?;
    if !with_secrets {
        for e in &mut vault.entries {
            e.secret = "***".into();
            for (label, value) in &mut e.fields {
                if is_sensitive_field(label) {
                    *value = "***".into();
                }
            }
        }
        eprintln!(
            "{}",
            "  (секреты и чувствительные поля — мнемоники и т.п. — скрыты; для бэкапа с секретами — флаг --with-secrets)".yellow()
        );
    } else {
        eprintln!(
            "{}",
            "  ⚠ экспорт содержит секреты в открытом виде!".red().bold()
        );
    }
    println!("{}", serde_json::to_string_pretty(&vault)?);
    Ok(())
}

pub fn change_master() -> Result<()> {
    let (vault, old_pw) = load()?;
    if std::env::var("BLACKBOX_MASTER").is_ok() {
        eprintln!(
            "{}",
            "  BLACKBOX_MASTER задан — новый пароль всё равно спросим, а для последующих команд не забудьте обновить переменную".yellow()
        );
    } else {
        let again = rpassword::prompt_password("Подтвердите ТЕКУЩИЙ мастер-пароль: ")?;
        if again != old_pw {
            bail!("не совпадает с текущим мастер-паролем");
        }
    }
    let new_pw = master_password_new()?;
    persist(&vault, &new_pw)?;
    println!("{}", "  ✓ мастер-пароль сменён".green());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vault() -> Vault {
        Vault {
            version: 1,
            entries: vec![Entry {
                id: "abcd".into(),
                name: "тест".into(),
                kind: "password".into(),
                secret: "hunter2-секрет".into(),
                fields: vec![
                    (
                        "🔑 мнемоника BIP39".into(),
                        "abandon abandon abandon".into(),
                    ),
                    ("публичный адрес".into(), "So11".into()),
                ],
                created: "2026-01-01 00:00".into(),
            }],
        }
    }

    #[test]
    fn roundtrip_v2() {
        let blob = encrypt(&sample_vault(), "master-pass-1").unwrap();
        assert_eq!(&blob[..4], MAGIC);
        assert_eq!(blob[4], VERSION);
        let v = decrypt(&blob, "master-pass-1").unwrap();
        assert_eq!(v.entries[0].secret, "hunter2-секрет");
        assert_eq!(v.entries[0].fields[1].1, "So11");
    }

    #[test]
    fn wrong_password_fails() {
        let blob = encrypt(&sample_vault(), "right").unwrap();
        assert!(decrypt(&blob, "wrong").is_err());
    }

    #[test]
    fn legacy_v1_blob_readable() {
        // Собираем v1- blob вручную (Argon2 по дефолтам crate) — старый vault должен читаться.
        use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
        use chacha20poly1305::XChaCha20Poly1305;
        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
        let key = kdf_legacy(b"old-master", &salt);
        let cipher = XChaCha20Poly1305::new((&key).into());
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ct = cipher
            .encrypt(
                &nonce,
                serde_json::to_vec(&sample_vault()).unwrap().as_ref(),
            )
            .unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(MAGIC);
        blob.push(1);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(nonce.as_slice());
        blob.extend_from_slice(&ct);
        let v = decrypt(&blob, "old-master").unwrap();
        assert_eq!(v.entries.len(), 1);
    }

    fn kdf_legacy(password: &[u8], salt: &[u8; 16]) -> [u8; 32] {
        let mut out = [0u8; 32];
        argon2::Argon2::default()
            .hash_password_into(password, salt, &mut out)
            .unwrap();
        out
    }

    #[test]
    fn sensitive_field_detection() {
        assert!(is_sensitive_field("🔑 мнемоника BIP39"));
        assert!(is_sensitive_field("seed (hex)"));
        assert!(is_sensitive_field("приватный ключ (base58, 64B)"));
        assert!(is_sensitive_field("WIF (Bitcoin)"));
        assert!(is_sensitive_field("id.json (Solana)"));
        assert!(is_sensitive_field("bytes JSON"));
        assert!(!is_sensitive_field("адрес"));
        assert!(!is_sensitive_field("публичный ключ"));
        assert!(!is_sensitive_field("публичный ключ (base58)"));
        assert!(!is_sensitive_field("адрес EIP-55"));
        assert!(!is_sensitive_field("логин"));
    }

    #[test]
    fn ids_unique_against_existing() {
        let mut v = sample_vault();
        v.entries[0].id = "0001".into();
        let id = new_id(&v);
        assert_ne!(id, "0001");
        assert_eq!(id.len(), 4);
    }
}
