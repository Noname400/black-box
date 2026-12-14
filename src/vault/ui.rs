//! Операции без диалогов, вывода и чтения пароля из окружения.
use super::*;
use std::fs;

fn read_vault(password: &str) -> Result<Vault> {
    prepare_layout(false)?;
    decrypt(
        &fs::read(vault_path()).context("не удалось прочитать хранилище")?,
        password,
    )
}

pub fn load(password: &str) -> Result<Vec<Entry>> {
    Ok(read_vault(password)?.entries)
}

pub fn create(password: &str, hint: &str) -> Result<String> {
    let words = create_vault(password, hint, true)?;
    Ok(words.expect("восстановление включено").to_string())
}

pub fn set_hint(text: &str) -> Result<()> {
    dir_ready()?;
    let path = hint_path();
    if text.trim().is_empty() {
        match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => (),
        }
    } else {
        write_atomic(format!("{}\n", text.trim()).as_bytes(), &path, false)?;
    }
    Ok(())
}

pub fn save(password: &str, entry: Entry) -> Result<()> {
    let mut vault = read_vault(password)?;
    save_entry(&mut vault, entry)?;
    persist(&vault, password)
}

pub fn toggle_favorite(password: &str, id: &str) -> Result<bool> {
    let mut vault = read_vault(password)?;
    let i = exact_id(&vault, id)?;
    vault.entries[i].favorite ^= true;
    persist(&vault, password)?;
    Ok(vault.entries[i].favorite)
}

pub fn delete(password: &str, id: &str) -> Result<()> {
    let mut vault = read_vault(password)?;
    let i = exact_id(&vault, id)?;
    vault.entries.remove(i);
    persist(&vault, password)
}

pub fn export(password: &str) -> Result<String> {
    let mut vault = read_vault(password)?;
    redact(&mut vault);
    Ok(serde_json::to_string_pretty(&vault)?)
}

pub fn change(old: &str, new: &str) -> Result<()> {
    validate_password(new)?;
    prepare_layout(false)?;
    let blob = fs::read(vault_path())?;
    let vault = decrypt(&blob, old)?;
    replace_password(&blob, &vault, old, new)
}

pub fn recover(words: &str, new: &str) -> Result<()> {
    validate_password(new)?;
    prepare_layout(false)?;
    let path = vault_path();
    let blob = fs::read(&path)?;
    if !recovery_available(&blob) {
        bail!("в хранилище нет мнемоники восстановления");
    }
    let (dek, _) = unlock_recovery(&blob, words)?;
    write_blob(&rebuild_wrap(&blob, &dek, new)?, &path)
}

/// Проверяем и копируем одни и те же байты, не переключая активное хранилище.
pub fn import(path: &std::path::Path, name: &str, password: &str) -> Result<()> {
    if !valid_name(name) {
        bail!("недопустимое имя хранилища");
    }
    prepare_layout(false)?;
    let target = vaults_dir().join(format!("{name}.blk"));
    if target.exists() {
        bail!("хранилище «{name}» уже существует");
    }
    if !path.is_file() {
        bail!("укажите файл хранилища");
    }
    let blob = fs::read(path).context("не удалось прочитать файл хранилища")?;
    decrypt(&blob, password)?;
    write_new(&blob, &target)
}

fn snapshots() -> Result<Vec<PathBuf>> {
    let prefix = format!("{}-", vault_name());
    let dir = vaults_dir().join("backups");
    let mut paths = Vec::new();
    for item in fs::read_dir(dir)? {
        let item = item?;
        let name = item.file_name();
        let Some(ts) = name
            .to_str()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.strip_suffix(".blk"))
        else {
            continue;
        };
        // Старые копии без долей секунды тоже читаются. Не захватываем имена с общим префиксом.
        if chrono::NaiveDateTime::parse_from_str(ts, "%Y%m%d-%H%M%S%.f").is_ok()
            && item.file_type()?.is_file()
        {
            paths.push(item.path());
        }
    }
    Ok(paths)
}

fn newest_first(paths: &mut [PathBuf]) {
    paths.sort_by_cached_key(|p| {
        std::cmp::Reverse((
            p.metadata().and_then(|m| m.modified()).ok(),
            p.file_stem().map(|s| s.to_owned()),
        ))
    });
}

pub fn backups() -> Vec<PathBuf> {
    let mut paths = snapshots().unwrap_or_default();
    let active = vault_path();
    paths.extend(
        (1..=3)
            .map(|i| active.with_extension(format!("blk.bak{i}")))
            .filter(|p| p.is_file()),
    );
    newest_first(&mut paths);
    paths
}

pub fn backup() -> Result<PathBuf> {
    prepare_layout(false)?;
    let path = vault_path();
    if !path.exists() {
        bail!(
            "хранилище «{}» ещё не создано — сначала задай мастер-пароль: blackbox store init",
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
    let ts = Local::now().format("%Y%m%d-%H%M%S%.9f");
    let dst = dir.join(format!("{}-{ts}.blk", vault_name()));
    write_new(&fs::read(&path)?, &dst)?;
    let mut copies = snapshots()?;
    newest_first(&mut copies);
    for old in copies.into_iter().filter(|p| p != &dst).skip(9) {
        fs::remove_file(old)?;
    }
    Ok(dst)
}
