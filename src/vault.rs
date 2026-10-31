//! Зашифрованные именованные хранилища.
//! Каталог: BLACKBOX_HOME или ~/.blackbox, файлы — `<имя>.blk` в подкаталоге `vaults/`.
//! v3: конверт (DEK) + пароль и опциональная мнемоника восстановления; v1/v2 читаются.
//! Запись атомарная; перед заменой — ротационные бэкапы `.bak1..3`.

use anyhow::{anyhow, bail, Context, Result};
use chrono::Local;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

const MAGIC: &[u8; 4] = b"BLKX";
const VERSION: u8 = 3;
const V2: u8 = 2;
const WRAP_LEN: usize = 48; // 32 DEK + 16 tag
const FLAG_RECOVERY: u8 = 1;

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

/// Каталог хранилищ: BLACKBOX_HOME (общий для всех) или ~/.blackbox.
pub fn vault_dir() -> PathBuf {
    if let Ok(d) = std::env::var("BLACKBOX_HOME") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    let home = dirs::home_dir().expect("no home dir");
    home.join(".blackbox")
}

pub fn vaults_dir() -> PathBuf {
    vault_dir().join("vaults")
}

/// Допустимое имя хранилища: буквы/цифры/`-`/`_`, 1..=40 символов.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn vault_name() -> String {
    std::env::var("BLACKBOX_VAULT")
        .ok()
        .filter(|s| valid_name(s))
        .unwrap_or_else(|| "personal".to_string())
}

pub fn vault_path() -> PathBuf {
    vaults_dir().join(format!("{}.blk", vault_name()))
}

pub fn hint_path() -> PathBuf {
    vaults_dir().join(format!("{}.hint", vault_name()))
}

pub fn vault_exists(name: &str) -> bool {
    valid_name(name) && vaults_dir().join(format!("{name}.blk")).exists()
}

/// Список хранилищ: (имя, размер файла).
pub fn list_vaults() -> Vec<(String, u64)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(vaults_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "blk").unwrap_or(false) {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    out.push((stem.to_string(), size));
                }
            }
        }
    }
    out.sort();
    out
}

/// Общий каталог (BLACKBOX_HOME) — файлы 0660, чтобы читал второй пользователь.
#[cfg_attr(windows, allow(dead_code))]
fn shared() -> bool {
    std::env::var("BLACKBOX_HOME")
        .map(|d| !d.trim().is_empty())
        .unwrap_or(false)
}

fn dir_ready() -> Result<()> {
    let dirs = vaults_dir();
    std::fs::create_dir_all(&dirs)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let root = vault_dir();
        let mode = if shared() { 0o770 } else { 0o700 };
        let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode));
        let _ = std::fs::set_permissions(&dirs, std::fs::Permissions::from_mode(mode));
    }
    Ok(())
}

/// Создать каталоги и перенести старый одиночный `vault.blk` в `vaults/personal.blk`.
pub fn ensure_layout() -> Result<()> {
    dir_ready()?;
    let legacy = vault_dir().join("vault.blk");
    let target = vaults_dir().join("personal.blk");
    if legacy.exists() && !target.exists() {
        std::fs::rename(&legacy, &target)?;
        eprintln!(
            "{}",
            "  ↻ старый vault.blk перенесён в vaults/personal.blk".dimmed()
        );
    }
    Ok(())
}

// ─────────────────── криптография ───────────────────

fn kdf_bytes(secret: &[u8], salt: &[u8; 16], version: u8) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};
    let mut out = [0u8; 32];
    // v1 (legacy): дефолтные параметры crate — чтобы старые vault читались.
    // v2/v3: Argon2id 64 MiB, 3 итерации, 4 потока (рекомендация OWASP).
    let params: Params = if version <= 1 {
        Params::default()
    } else {
        Params::new(65_536, 3, 4, Some(32)).expect("argon2 params") // m=64 MiB, t=3, p=4
    };
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    a2.hash_password_into(secret, salt, &mut out)
        .expect("argon2 kdf");
    out
}

fn kdf(password: &str, salt: &[u8; 16], version: u8) -> [u8; 32] {
    kdf_bytes(password.as_bytes(), salt, version)
}

fn seal(key: &[u8; 32], nonce: &[u8; 24], plain: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(XNonce::from_slice(nonce), plain)
        .map_err(|_| anyhow!("шифрование не удалось"))
}

fn open(key: &[u8; 32], nonce: &[u8; 24], ct: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(nonce), ct)
        .map_err(|_| anyhow!("неверный пароль / мнемоника (или файл повреждён)"))
}

struct V3<'a> {
    flags: u8,
    salt_pw: [u8; 16],
    nonce_pw: [u8; 24],
    wrap_pw: &'a [u8],
    rec: Option<([u8; 16], [u8; 24], &'a [u8])>,
    nonce_data: [u8; 24],
    ct: &'a [u8],
}

fn parse_v3(blob: &[u8]) -> Result<V3<'_>> {
    if blob.len() < 6 + 16 + 24 + WRAP_LEN + 24 || &blob[..4] != MAGIC || blob[4] != VERSION {
        bail!("файл хранилища повреждён или не является black-box vault v3");
    }
    let mut pos = 5;
    let flags = blob[pos];
    pos += 1;
    let mut salt_pw = [0u8; 16];
    salt_pw.copy_from_slice(&blob[pos..pos + 16]);
    pos += 16;
    let mut nonce_pw = [0u8; 24];
    nonce_pw.copy_from_slice(&blob[pos..pos + 24]);
    pos += 24;
    let wrap_pw = &blob[pos..pos + WRAP_LEN];
    pos += WRAP_LEN;
    let rec = if flags & FLAG_RECOVERY != 0 {
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&blob[pos..pos + 16]);
        pos += 16;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&blob[pos..pos + 24]);
        pos += 24;
        let wrap = &blob[pos..pos + WRAP_LEN];
        pos += WRAP_LEN;
        Some((salt, nonce, wrap))
    } else {
        None
    };
    let mut nonce_data = [0u8; 24];
    nonce_data.copy_from_slice(&blob[pos..pos + 24]);
    pos += 24;
    Ok(V3 {
        flags,
        salt_pw,
        nonce_pw,
        wrap_pw,
        rec,
        nonce_data,
        ct: &blob[pos..],
    })
}

fn decrypt_data(dek: &[u8; 32], nonce: &[u8; 24], ct: &[u8]) -> Result<Vault> {
    let plain = open(dek, nonce, ct)?;
    Ok(serde_json::from_slice(&plain)?)
}

/// v3: DEK случайный, пароль разворачивает его; при recovery — второй конверт под мнемонику.
fn encrypt_v3(vault: &Vault, password: &str, recovery_entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    use rand::RngCore;
    let mut dek = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut dek);
    let mut salt_pw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_pw);
    let kek = kdf(password, &salt_pw, VERSION);
    let nonce_pw: [u8; 24] = rand::random();
    let wrap_pw = seal(&kek, &nonce_pw, &dek)?;

    let mut flags = 0u8;
    let mut rec_block: Vec<u8> = Vec::new();
    if let Some(entropy) = recovery_entropy {
        flags |= FLAG_RECOVERY;
        let mut salt_rec = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt_rec);
        let kek_rec = kdf_bytes(entropy, &salt_rec, VERSION);
        let nonce_rec: [u8; 24] = rand::random();
        let wrap_rec = seal(&kek_rec, &nonce_rec, &dek)?;
        rec_block.extend_from_slice(&salt_rec);
        rec_block.extend_from_slice(&nonce_rec);
        rec_block.extend_from_slice(&wrap_rec);
    }

    let nonce_data: [u8; 24] = rand::random();
    let plain = serde_json::to_vec(vault)?;
    let ct = seal(&dek, &nonce_data, &plain)?;

    let mut blob = Vec::with_capacity(6 + 16 + 24 + WRAP_LEN + rec_block.len() + 24 + ct.len());
    blob.extend_from_slice(MAGIC);
    blob.push(VERSION);
    blob.push(flags);
    blob.extend_from_slice(&salt_pw);
    blob.extend_from_slice(&nonce_pw);
    blob.extend_from_slice(&wrap_pw);
    blob.extend_from_slice(&rec_block);
    blob.extend_from_slice(&nonce_data);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Перепаковать пароль, сохранив DEK и блок восстановления (данные не меняются).
fn rewrap_password(blob: &[u8], old: &str, new: &str) -> Result<Vec<u8>> {
    let env = parse_v3(blob)?;
    let kek_old = kdf(old, &env.salt_pw, VERSION);
    let dek_vec = open(&kek_old, &env.nonce_pw, env.wrap_pw)?;
    let mut dek = [0u8; 32];
    if dek_vec.len() != 32 {
        bail!("повреждён конверт ключа");
    }
    dek.copy_from_slice(&dek_vec);
    rebuild_wrap(blob, &dek, new)
}

/// Собрать файл заново с новым конвертом пароля (DEK и recovery-блок сохраняются).
fn rebuild_wrap(blob: &[u8], dek: &[u8; 32], new: &str) -> Result<Vec<u8>> {
    let env = parse_v3(blob)?;
    let mut salt_pw = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt_pw);
    let kek_new = kdf(new, &salt_pw, VERSION);
    let nonce_pw: [u8; 24] = rand::random();
    let wrap_pw = seal(&kek_new, &nonce_pw, dek)?;

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(env.flags);
    out.extend_from_slice(&salt_pw);
    out.extend_from_slice(&nonce_pw);
    out.extend_from_slice(&wrap_pw);
    if let Some((salt, nonce, wrap)) = env.rec {
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(wrap);
    }
    out.extend_from_slice(&env.nonce_data);
    out.extend_from_slice(env.ct);
    Ok(out)
}

fn decrypt(blob: &[u8], password: &str) -> Result<Vault> {
    let file_version = *blob.get(4).unwrap_or(&0);
    if blob.len() < 45 || &blob[..4] != MAGIC {
        bail!("файл хранилища повреждён или не является black-box vault");
    }
    if file_version > VERSION {
        bail!(
            "неподдерживаемая версия хранилища: {} (ожидается ≤ {})",
            file_version,
            VERSION
        );
    }
    if file_version == VERSION {
        let env = parse_v3(blob)?;
        let kek = kdf(password, &env.salt_pw, VERSION);
        let dek_vec = open(&kek, &env.nonce_pw, env.wrap_pw)?;
        let mut dek = [0u8; 32];
        if dek_vec.len() != 32 {
            bail!("повреждён конверт ключа");
        }
        dek.copy_from_slice(&dek_vec);
        return decrypt_data(&dek, &env.nonce_data, env.ct);
    }

    // v1/v2: ключ напрямую из пароля.
    if file_version < V2 {
        eprintln!(
            "{}",
            format!("  формат хранилища v{file_version} — будет обновлён при первой записи")
                .dimmed()
        );
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[5..21]);
    let nonce = &blob[21..45];
    let ct = &blob[45..];
    let key = kdf(password, &salt, file_version);
    let plain = open(&key, nonce.try_into().unwrap(), ct)?;
    Ok(serde_json::from_slice(&plain)?)
}

/// Есть ли в файле блок восстановления по мнемонике.
pub fn recovery_available(blob: &[u8]) -> bool {
    blob.get(4) == Some(&VERSION) && blob.get(5).map(|f| f & FLAG_RECOVERY != 0).unwrap_or(false)
}

// ─────────────────── мастер-пароль ───────────────────

fn ask(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).context("не удалось прочитать ввод")
}

fn ask_plain(prompt: &str) -> Result<String> {
    use std::io::{BufRead, Write};
    if !std::io::stdin().is_terminal() {
        return Ok(String::new());
    }
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn master_password() -> Result<String> {
    if let Ok(p) = std::env::var("BLACKBOX_MASTER") {
        return Ok(p);
    }
    ask(&format!("Мастер-пароль [{}]: ", vault_name()))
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
        let a = ask(&format!(
            "Новый мастер-пароль [{}] (мин. 8 символов): ",
            vault_name()
        ))?;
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

fn write_blob(blob: &[u8], path: &std::path::Path) -> Result<()> {
    rotate_backups(path)?;
    let tmp = path.with_extension("blk.tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(blob)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared() { 0o660 } else { 0o600 };
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    }
    std::fs::rename(&tmp, path)?;
    #[cfg(windows)]
    restrict_to_current_user(path);
    Ok(())
}

/// Перешифровать данные новым nonce, не меняя DEK и блок восстановления.
fn reencrypt_data(blob: &[u8], password: &str, vault: &Vault) -> Result<Vec<u8>> {
    let env = parse_v3(blob)?;
    let kek = kdf(password, &env.salt_pw, VERSION);
    let dek_vec = open(&kek, &env.nonce_pw, env.wrap_pw)?;
    let mut dek = [0u8; 32];
    if dek_vec.len() != 32 {
        bail!("повреждён конверт ключа");
    }
    dek.copy_from_slice(&dek_vec);

    let nonce_data: [u8; 24] = rand::random();
    let plain = serde_json::to_vec(vault)?;
    let ct = seal(&dek, &nonce_data, &plain)?;

    let mut out = Vec::with_capacity(blob.len() + ct.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(env.flags);
    out.extend_from_slice(&env.salt_pw);
    out.extend_from_slice(&env.nonce_pw);
    out.extend_from_slice(env.wrap_pw);
    if let Some((salt, nonce, wrap)) = env.rec {
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(wrap);
    }
    out.extend_from_slice(&nonce_data);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn load() -> Result<(Vault, String)> {
    ensure_layout()?;
    let path = vault_path();
    if !path.exists() {
        bail!(
            "хранилище «{}» не создано — создай его: blackbox --vault {} store init",
            vault_name(),
            vault_name()
        );
    }
    let blob = std::fs::read(&path)?;
    let pw = master_password()?;
    let v = decrypt(&blob, &pw)?;
    Ok((v, pw))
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

/// Атомарная запись: tmp-файл в той же директории → fsync → 0600 → rename.
/// Для существующего v3 сохраняет DEK и блок восстановления по мнемонике.
fn persist(vault: &Vault, password: &str) -> Result<()> {
    dir_ready()?;
    let path = vault_path();
    let blob = if path.exists() {
        let old = std::fs::read(&path)?;
        if old.get(4) == Some(&VERSION) {
            reencrypt_data(&old, password, vault)?
        } else {
            encrypt_v3(vault, password, None)?
        }
    } else {
        encrypt_v3(vault, password, None)?
    };
    write_blob(&blob, &path)
}

/// Windows: ACL только для текущего пользователя (best-effort, без наследования).
#[cfg(windows)]
fn restrict_to_current_user(path: &std::path::Path) {
    use std::process::{Command, Stdio};
    let Ok(user) = std::env::var("USERNAME") else {
        return;
    };
    if user.is_empty() {
        return;
    }
    let _ = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("{user}:F")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Бэкап: копия зашифрованного файла в `vaults/backups` (хранится 10 последних на хранилище).
/// Мастер-пароль не нужен — файл уже зашифрован.
pub fn backup() -> Result<()> {
    let path = vault_path();
    if !path.exists() {
        bail!(
            "хранилище «{}» ещё не создано — сначала задай мастер-пароль: blackbox --vault {} store init",
            vault_name(),
            vault_name()
        );
    }
    let dir = vaults_dir().join("backups");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared() { 0o770 } else { 0o700 };
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    }
    let ts = Local::now().format("%Y%m%d-%H%M%S");
    let dst = dir.join(format!("{}-{ts}.blk", vault_name()));
    std::fs::copy(&path, &dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared() { 0o660 } else { 0o600 };
        let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(windows)]
    restrict_to_current_user(&dst);
    // ротация: 10 последних копий этого хранилища
    let prefix = format!("{}-", vault_name());
    let mut list: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.extension().map(|e| e == "blk").unwrap_or(false)
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with(&prefix))
                    .unwrap_or(false)
        })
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

/// Инициализация нового именованного хранилища (с подсказкой и мнемоникой восстановления).
pub fn init(hint_arg: Option<String>, recovery: bool) -> Result<()> {
    ensure_layout()?;
    let path = vault_path();
    if path.exists() {
        eprintln!(
            "{}",
            format!(
                "  хранилище «{}» уже существует: {} (смена пароля: blackbox store passwd)",
                vault_name(),
                path.display()
            )
            .yellow()
        );
        return Ok(());
    }
    let pw = master_password_new()?;
    let hint_text = match hint_arg {
        Some(h) => h,
        None => match std::env::var("BLACKBOX_HINT") {
            Ok(h) => h,
            Err(_) => {
                if std::io::stdin().is_terminal() {
                    ask_plain("Подсказка к паролю (необязательно, хранится открыто): ")?
                } else {
                    String::new()
                }
            }
        },
    };
    let mnemonic = if recovery {
        Some(
            bip39::Mnemonic::generate_in(bip39::Language::English, 24)
                .map_err(|e| anyhow!("не удалось сгенерировать мнемонику: {e}"))?,
        )
    } else {
        None
    };
    let entropy = mnemonic.as_ref().map(|m| m.to_entropy());
    let blob = encrypt_v3(
        &Vault {
            version: 3,
            entries: vec![],
        },
        &pw,
        entropy.as_deref(),
    )?;
    write_blob(&blob, &path)?;
    if !hint_text.trim().is_empty() {
        set_hint(&hint_text)?;
    }
    println!(
        "{}",
        format!(
            "  ✓ хранилище «{}» создано: {}",
            vault_name(),
            path.display()
        )
        .green()
    );
    println!(
        "{}",
        format!("  файл можно скопировать одним файлом: {}", path.display()).dimmed()
    );
    if let Some(m) = mnemonic {
        println!();
        println!(
            "{}",
            "  ⚠ МНЕМОНИКА ВОССТАНОВЛЕНИЯ (24 слова) — запиши на бумагу и не храни рядом с паролем:"
                .yellow()
                .bold()
        );
        let words: Vec<&str> = m.words().collect();
        for row in words.chunks(4) {
            println!("     {}", row.join("  "));
        }
        println!();
        println!(
            "{}",
            "  восстановление: blackbox store recover (нужна эта мнемоника)".dimmed()
        );
    } else {
        println!(
            "{}",
            "  ⚠ восстановление отключено — забытый пароль означает потерю данных".yellow()
        );
    }
    Ok(())
}

/// Восстановление доступа по мнемонике: расшифровать, задать новый пароль.
pub fn recover() -> Result<()> {
    ensure_layout()?;
    let path = vault_path();
    if !path.exists() {
        bail!("хранилище «{}» не найдено", vault_name());
    }
    let blob = std::fs::read(&path)?;
    if !recovery_available(&blob) {
        bail!(
            "в хранилище «{}» нет мнемоники восстановления (создано без неё)",
            vault_name()
        );
    }
    if let Some(h) = read_hint()? {
        println!("{}", format!("  подсказка к паролю: {h}").dimmed());
    }
    let words = ask("Мнемоника восстановления (24 слова): ")?;
    let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, words.trim())
        .map_err(|e| anyhow!("мнемоника не распознана: {e}"))?;
    let entropy = m.to_entropy();
    let env = parse_v3(&blob)?;
    let (salt, nonce, wrap) = env.rec.ok_or_else(|| anyhow!("нет блока восстановления"))?;
    let kek = kdf_bytes(&entropy, &salt, VERSION);
    let dek_vec = open(&kek, &nonce, wrap)?;
    if dek_vec.len() != 32 {
        bail!("повреждён конверт ключа");
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&dek_vec);
    let vault = decrypt_data(&dek, &env.nonce_data, env.ct)?;
    println!(
        "{}",
        format!("  ✓ мнемоника верна, записей: {}", vault.entries.len()).green()
    );
    let new_pw = master_password_new()?;
    let new_blob = rebuild_wrap(&blob, &dek, &new_pw)?;
    write_blob(&new_blob, &path)?;
    println!(
        "{}",
        "  ✓ новый мастер-пароль установлен, мнемоника осталась прежней".green()
    );
    Ok(())
}

fn read_hint() -> Result<Option<String>> {
    let p = hint_path();
    if !p.exists() {
        return Ok(None);
    }
    let s = std::fs::read_to_string(p)?.trim().to_string();
    Ok((!s.is_empty()).then_some(s))
}

/// Подсказка к паролю (хранится открытым текстом, чтобы помочь вспомнить).
pub fn hint() -> Result<Option<String>> {
    read_hint()
}

pub fn set_hint(text: &str) -> Result<()> {
    dir_ready()?;
    let p = hint_path();
    if text.trim().is_empty() {
        let _ = std::fs::remove_file(&p);
        println!("{}", "  ✓ подсказка удалена".green());
    } else {
        std::fs::write(&p, format!("{}\n", text.trim()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if shared() { 0o660 } else { 0o600 };
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode));
        }
        #[cfg(windows)]
        restrict_to_current_user(&p);
        println!(
            "{}",
            format!("  ✓ подсказка сохранена: {}", p.display()).green()
        );
    }
    Ok(())
}

/// Список хранилищ с размерами и путями (для переноса на флешку).
pub fn print_vaults() -> Result<()> {
    ensure_layout()?;
    let list = list_vaults();
    if list.is_empty() {
        println!(
            "{}",
            "  хранилищ нет — создай: blackbox store init".dimmed()
        );
        return Ok(());
    }
    println!(
        "  {:<20} {:>9}  {}",
        "имя".bold(),
        "размер".bold(),
        "путь".bold()
    );
    for (name, size) in list {
        let mark = if name == vault_name() { "▸" } else { " " };
        println!(
            "{} {:<20} {:>9}  {}",
            mark,
            name,
            size,
            vaults_dir().join(format!("{name}.blk")).display()
        );
    }
    println!();
    println!(
        "{}",
        "  перенос: скопируй нужный .blk на флешку и открой: blackbox --vault <имя>".dimmed()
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
    ensure_layout()?;
    let path = vault_path();
    if !path.exists() {
        bail!(
            "хранилище «{}» не найдено — создай: blackbox --vault {} store init",
            vault_name(),
            vault_name()
        );
    }
    let blob = std::fs::read(&path)?;
    let old_pw = master_password()?;
    let vault = decrypt(&blob, &old_pw)?;
    if std::env::var("BLACKBOX_MASTER").is_ok() {
        eprintln!(
            "{}",
            "  BLACKBOX_MASTER задан — новый пароль всё равно спросим, а для последующих команд не забудьте обновить переменную".yellow()
        );
    } else {
        let again = ask("Подтвердите ТЕКУЩИЙ мастер-пароль: ")?;
        if again != old_pw {
            bail!("не совпадает с текущим мастер-паролем");
        }
    }
    let new_pw = master_password_new()?;
    let new_blob = if blob.get(4) == Some(&VERSION) {
        rewrap_password(&blob, &old_pw, &new_pw)?
    } else {
        encrypt_v3(&vault, &new_pw, None)?
    };
    write_blob(&new_blob, &path)?;
    println!(
        "{}",
        format!(
            "  ✓ мастер-пароль хранилища «{}» сменён; мнемоника восстановления не изменилась",
            vault_name()
        )
        .green()
    );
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
    fn roundtrip_v3() {
        let blob = encrypt_v3(&sample_vault(), "master-pass-1", None).unwrap();
        assert_eq!(&blob[..4], MAGIC);
        assert_eq!(blob[4], VERSION);
        assert!(!recovery_available(&blob));
        let v = decrypt(&blob, "master-pass-1").unwrap();
        assert_eq!(v.entries[0].secret, "hunter2-секрет");
        assert_eq!(v.entries[0].fields[1].1, "So11");
    }

    #[test]
    fn wrong_password_fails() {
        let blob = encrypt_v3(&sample_vault(), "right", None).unwrap();
        assert!(decrypt(&blob, "wrong").is_err());
    }

    #[test]
    fn recovery_unwraps_dek() {
        let entropy = [7u8; 32];
        let blob = encrypt_v3(&sample_vault(), "pw-12345678", Some(&entropy)).unwrap();
        assert!(recovery_available(&blob));
        let env = parse_v3(&blob).unwrap();
        let (salt, nonce, wrap) = env.rec.expect("recovery block");
        let kek = kdf_bytes(&entropy, &salt, VERSION);
        let dek_vec = open(&kek, &nonce, wrap).unwrap();
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&dek_vec);
        let v = decrypt_data(&dek, &env.nonce_data, env.ct).unwrap();
        assert_eq!(v.entries[0].secret, "hunter2-секрет");

        // неверная мнемоника — конверт не открывается
        let bad = kdf_bytes(&[9u8; 32], &salt, VERSION);
        assert!(open(&bad, &nonce, wrap).is_err());
    }

    #[test]
    fn rewrap_password_keeps_recovery() {
        let entropy = [7u8; 32];
        let blob = encrypt_v3(&sample_vault(), "old-pass-123", Some(&entropy)).unwrap();
        let new_blob = rewrap_password(&blob, "old-pass-123", "new-pass-123").unwrap();
        assert!(decrypt(&new_blob, "new-pass-123").is_ok());
        assert!(decrypt(&new_blob, "old-pass-123").is_err());
        assert!(recovery_available(&new_blob));
    }

    #[test]
    fn reencrypt_data_keeps_recovery_and_password() {
        let entropy = [7u8; 32];
        let blob = encrypt_v3(&sample_vault(), "pw-12345678", Some(&entropy)).unwrap();
        let mut changed = sample_vault();
        changed.entries[0].name = "новое имя".into();
        let new_blob = reencrypt_data(&blob, "pw-12345678", &changed).unwrap();
        assert!(recovery_available(&new_blob));
        let v = decrypt(&new_blob, "pw-12345678").unwrap();
        assert_eq!(v.entries[0].name, "новое имя");
    }

    #[test]
    fn legacy_v2_blob_readable() {
        use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
        use chacha20poly1305::XChaCha20Poly1305;
        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
        let key = kdf("v2-master", &salt, 2);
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
        blob.push(2);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(nonce.as_slice());
        blob.extend_from_slice(&ct);
        let v = decrypt(&blob, "v2-master").unwrap();
        assert_eq!(v.entries.len(), 1);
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
