//! Генерация SSH-ключей: ed25519 в стандартном OpenSSH-формате.
//! Приватный ключ: new-format PEM ("openssh-key-v1", cipher "none").
//! Публичный ключ: строка для authorized_keys + отпечаток SHA256 (как ssh-keygen -l).

use anyhow::Result;
use base64::Engine;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

pub struct SshKeyPair {
    /// Строка для authorized_keys: "ssh-ed25519 <base64> comment"
    pub public_line: String,
    /// PEM-файл приватного ключа (OpenSSH new format)
    pub private_pem: String,
    /// Отпечаток публичного ключа: "SHA256:..." (совместим с ssh-keygen -l)
    pub fingerprint: String,
}

const KEY_TYPE: &[u8] = b"ssh-ed25519";
const MAGIC: &[u8] = b"openssh-key-v1\0";

fn ssh_str(s: &[u8]) -> Vec<u8> {
    let mut out = (s.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(s);
    out
}

/// Публичный blob: string("ssh-ed25519") + string(pubkey32)
fn public_blob(pub32: &[u8; 32]) -> Vec<u8> {
    let mut b = ssh_str(KEY_TYPE);
    b.extend_from_slice(&ssh_str(pub32));
    b
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn generate(comment: &str) -> SshKeyPair {
    let signing = SigningKey::generate(&mut rand::thread_rng());
    let seed = signing.to_bytes(); // 32 байта
    let pub32 = signing.verifying_key().to_bytes();
    SshKeyPair {
        public_line: format!(
            "{} {} {}",
            String::from_utf8_lossy(KEY_TYPE),
            b64(&public_blob(&pub32)),
            comment
        ),
        private_pem: encode_private_pem(&seed, &pub32, comment),
        fingerprint: fingerprint(&pub32),
    }
}

/// Отпечаток SHA256 публичного blob'а (base64 без padding) — формат ssh-keygen.
pub fn fingerprint(pub32: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_blob(pub32));
    let s = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    format!("SHA256:{s}")
}

fn encode_private_pem(seed: &[u8; 32], pub32: &[u8; 32], comment: &str) -> String {
    let check: u32 = rand::random();

    // Приватная секция: check1, check2, string(keytype), string(pub), string(seed||pub), string(comment), padding
    let mut priv_sec: Vec<u8> = Vec::new();
    priv_sec.extend_from_slice(&check.to_be_bytes());
    priv_sec.extend_from_slice(&check.to_be_bytes());
    priv_sec.extend_from_slice(&ssh_str(KEY_TYPE));
    priv_sec.extend_from_slice(&ssh_str(pub32));
    let mut full_sk = seed.to_vec(); // OpenSSH хранит ed25519-ключ как seed(32)+pub(32)
    full_sk.extend_from_slice(pub32);
    priv_sec.extend_from_slice(&ssh_str(&full_sk));
    priv_sec.extend_from_slice(&ssh_str(comment.as_bytes()));
    // padding: длина секции кратна 8 (blocksize для cipher "none" = 8), байты 1..=padlen
    let padlen = 8 - (priv_sec.len() % 8);
    for p in 1..=padlen as u8 {
        priv_sec.push(p);
    }

    let mut container: Vec<u8> = Vec::new();
    container.extend_from_slice(MAGIC);
    container.extend_from_slice(&ssh_str(b"none")); // cipher
    container.extend_from_slice(&ssh_str(b"none")); // kdfname
    container.extend_from_slice(&ssh_str(b"")); // kdfoptions
    container.extend_from_slice(&1u32.to_be_bytes()); // nkeys = 1
    container.extend_from_slice(&ssh_str(&public_blob(pub32))); // public blob (unencrypted)
    container.extend_from_slice(&ssh_str(&priv_sec));

    // PEM в стиле OpenSSH: 70-символьные линии base64
    let body = b64(&container);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in body.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    pem
}

// ───────────────────────── parser (тесты: кросс-проверка с OpenSSH) ─────────────────────────

#[cfg(test)]
pub struct ParsedPrivate {
    pub check1: u32,
    pub check2: u32,
    pub keytype: String,
    pub public: Vec<u8>,
    pub private: Vec<u8>, // seed||pub
    pub comment: String,
}

#[cfg(test)]
struct Reader<'a> {
    d: &'a [u8],
    p: usize,
}

#[cfg(test)]
impl<'a> Reader<'a> {
    fn u32(&mut self) -> Result<u32> {
        if self.p + 4 > self.d.len() {
            anyhow::bail!("ssh blob: выход за границы");
        }
        let v = u32::from_be_bytes(self.d[self.p..self.p + 4].try_into().unwrap());
        self.p += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<Vec<u8>> {
        let n = self.u32()? as usize;
        if self.p + n > self.d.len() {
            anyhow::bail!("ssh blob: выход за границы");
        }
        let v = self.d[self.p..self.p + n].to_vec();
        self.p += n;
        Ok(v)
    }
}

/// Разобрать OpenSSH private PEM (только cipher/kdf "none", nkeys=1) — для тестов.
#[cfg(test)]
pub fn parse_private_pem(pem: &str) -> Result<ParsedPrivate> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let container = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|e| anyhow::anyhow!("не base64: {e}"))?;
    if !container.starts_with(MAGIC) {
        anyhow::bail!("нет magic openssh-key-v1");
    }
    let mut r = Reader {
        d: &container,
        p: MAGIC.len(),
    };
    let cipher = r.string()?;
    let kdfname = r.string()?;
    let _kdfopts = r.string()?;
    if cipher != b"none" || kdfname != b"none" {
        anyhow::bail!("этот парсер поддерживает только нешифрованные ключи (none/none)");
    }
    let nkeys = r.u32()?;
    if nkeys != 1 {
        anyhow::bail!("поддерживается nkeys=1, получено {nkeys}");
    }
    let _pub_blob = r.string()?; // публичный blob (пропускается: есть внутри priv-секции)
    let priv_sec = r.string()?;
    let mut pr = Reader { d: &priv_sec, p: 0 };
    let check1 = pr.u32()?;
    let check2 = pr.u32()?;
    let keytype = String::from_utf8(pr.string()?)?;
    let public = pr.string()?;
    let private = pr.string()?;
    let comment = String::from_utf8(pr.string()?)?;
    Ok(ParsedPrivate {
        check1,
        check2,
        keytype,
        public,
        private,
        comment,
    })
}

// ───────────────────────── CLI-команда gen ssh ─────────────────────────

use crate::SshOpts;
use colored::Colorize;
use std::path::PathBuf;

pub(crate) fn write_pair(path: &std::path::Path, pair: &SshKeyPair) -> Result<PathBuf> {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    let mut public = path.as_os_str().to_owned();
    public.push(".pub");
    let public = PathBuf::from(public);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // create_new защищает и от гонки при создании, и от битых симлинков.
    let create = |path: &std::path::Path, options: &mut OpenOptions| -> Result<_> {
        match options.write(true).create_new(true).open(path) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                anyhow::bail!(
                    "файл уже существует: {} — не перезаписываем",
                    path.display()
                )
            }
            result => Ok(result?),
        }
    };
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut private = create(path, &mut options)?;
    #[cfg(windows)]
    restrict_to_current_user(path);
    let result = (|| -> Result<()> {
        let mut file = create(&public, &mut OpenOptions::new())?;
        if let Err(e) = private
            .write_all(pair.private_pem.as_bytes())
            .and_then(|_| writeln!(file, "{}", pair.public_line))
        {
            drop(file);
            let _ = fs::remove_file(&public);
            return Err(e.into());
        }
        Ok(())
    })();
    if let Err(e) = result {
        drop(private);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(public)
}

/// Windows: снять наследование ACL и оставить доступ только текущему пользователю.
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

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(p)
}

pub fn cmd_ssh(o: SshOpts) -> Result<()> {
    let n = o.n.clamp(1, 20);
    if o.out.is_none() && o.save.is_none() {
        anyhow::bail!(
            "приватный ключ некуда сохранить: укажи --out PATH (файл в ~/.ssh) и/или --save NAME (в хранилище)"
        );
    }
    let mut saved: Vec<String> = Vec::new();
    let mut written: Vec<PathBuf> = Vec::new();
    let mut last_pub = String::new();

    for i in 0..n {
        let comment = if n > 1 {
            format!("{}-{}", o.name, i + 1)
        } else {
            o.name.clone()
        };
        let kp = generate(&comment);
        last_pub = kp.public_line.clone();

        println!("{}", "━".repeat(62).bright_black());
        if n > 1 {
            println!("{}", format!("  [{}/{}]", i + 1, n).dimmed());
        }
        println!("{}", format!("  🔑 SSH-ключ ed25519 • {comment}").bold());
        println!(
            "{}",
            format!("     {}", "добавь эту строку в authorized_keys на сервере:").dimmed()
        );
        println!("{}", format!("     {}", kp.public_line).white().bold());
        println!("{}", format!("  отпечаток: {}", kp.fingerprint).dimmed());

        if let Some(base) = &o.out {
            let path = if n > 1 {
                expand_tilde(&format!("{base}-{}", i + 1))
            } else {
                expand_tilde(base)
            };
            let pub_path = write_pair(&path, &kp)?;
            written.push(path.clone());
            println!(
                "{}",
                format!(
                    "     💾 {}: приватный (0600), {}: публичный",
                    path.display(),
                    pub_path.display()
                )
                .dimmed()
            );
            println!(
                "{}",
                format!(
                    "     👤 подключение к серверу: ssh-copy-id -i '{}' user@host",
                    pub_path.display()
                )
                .dimmed()
            );
        }

        if let Some(base) = &o.save {
            let name = if n > 1 {
                format!("{base}-{}", i + 1)
            } else {
                base.clone()
            };
            let fields = vec![
                (
                    "публичный ключ (authorized_keys)".to_string(),
                    kp.public_line.clone(),
                ),
                ("отпечаток SHA256".to_string(), kp.fingerprint.clone()),
                ("note".to_string(), o.note.clone()),
            ];
            crate::vault::add_entry(&name, "ssh", &kp.private_pem, &fields)?;
            saved.push(name);
        }
    }

    if o.copy {
        crate::clipboard_copy(&last_pub)?;
    }
    if !saved.is_empty() {
        eprintln!(
            "{}",
            format!(
                "  💾 в хранилище: {} (приватный PEM скрыт — blackbox store get <имя> --reveal)",
                saved.join(", ")
            )
            .dimmed()
        );
    }
    if written.len() == 1 {
        eprintln!(
            "{}",
            "  ⚠ приватный файл создан с правами 0600 (только вы читаете) — так и должно быть"
                .dimmed()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 test vector 1 (seed фиксирован) — public line и fingerprint должны
    /// совпадать с эталоном, посчитанным независимо (python hashlib/base64).
    #[test]
    fn rfc8032_public_line_and_fingerprint() {
        let pub32: [u8; 32] =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            format!("ssh-ed25519 {}", b64(&public_blob(&pub32))),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
        );
        assert_eq!(
            fingerprint(&pub32),
            "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8"
        );
    }

    /// Наш PEM -> наш парсер: roundtrip seed/pub/check/comment.
    #[test]
    fn pem_roundtrip() {
        let kp = generate("roundtrip@test");
        let p = parse_private_pem(&kp.private_pem).unwrap();
        assert_eq!(p.keytype, "ssh-ed25519");
        assert_eq!(p.check1, p.check2);
        assert_eq!(p.private.len(), 64);
        assert_eq!(&p.private[32..], &p.public[..]); // seed||pub: вторая половина = pub
        assert_eq!(p.comment, "roundtrip@test");
        assert!(kp
            .public_line
            .starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
    }

    /// Кросс-проверка с настоящим OpenSSH (ssh-keygen), если он установлен:
    /// наш PEM читается ssh-keygen, публичный ключ и отпечаток совпадают.
    #[test]
    fn cross_check_with_ssh_keygen() {
        use std::process::{Command, Stdio};
        let which = Command::new("ssh-keygen")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if which.is_err() {
            eprintln!("ssh-keygen не найден — кросс-тест пропущен");
            return;
        }
        let dir = std::env::temp_dir().join(format!("blackbox-ssh-test-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("id_ed25519");

        let kp = generate("cross@blackbox.test");
        std::fs::write(&key_path, &kp.private_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // ssh-keygen -y читает наш приватный ключ и печатает публичный
        let out = Command::new("ssh-keygen")
            .args(["-y", "-f", key_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ssh-keygen -y: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let publine_from_keygen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(publine_from_keygen, kp.public_line);

        // ssh-keygen -l по приватному файлу: отпечаток должен совпасть
        let out = Command::new("ssh-keygen")
            .args(["-l", "-f", key_path.to_str().unwrap()])
            .output()
            .unwrap();
        let fpr_out = String::from_utf8_lossy(&out.stdout);
        assert!(fpr_out.contains(&kp.fingerprint), "fpr mismatch: {fpr_out}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expand_tilde_uses_home() {
        let p = expand_tilde("~/.ssh/id_test");
        let home = dirs::home_dir().unwrap();
        assert_eq!(p, home.join(".ssh/id_test"));
        assert_eq!(expand_tilde("/tmp/x"), PathBuf::from("/tmp/x"));
        assert_eq!(expand_tilde("rel/x"), PathBuf::from("rel/x"));
    }
}
