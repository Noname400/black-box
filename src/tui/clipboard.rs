use anyhow::{Context, Result};
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
};

/// The helper owns the timer even after normal TUI exit. Clipboard APIs
/// do not offer atomic compare-and-clear, so cleanup is best effort.
pub(super) fn copy(text: &str) -> Result<()> {
    anyhow::ensure!(
        !text.contains('\0'),
        "буфер обмена не поддерживает нулевой символ"
    );
    let mut child = start(text)?;
    std::thread::Builder::new()
        .spawn(move || {
            let _ = child.wait();
        })
        .context("не удалось запустить ожидание очистки буфера обмена")?;
    Ok(())
}

#[cfg(unix)]
fn start(text: &str) -> Result<Child> {
    use std::os::unix::process::CommandExt;
    #[cfg(target_os = "macos")]
    let backends = [r#"
        hash_clip() { /usr/bin/shasum -a 256; }
        write_clip() { /usr/bin/pbcopy; }
        read_clip() { /usr/bin/pbpaste; }
        clear_clip() { /usr/bin/pbcopy </dev/null; }
    "#];
    #[cfg(not(target_os = "macos"))]
    let backends = [
        r#"
        command -v wl-paste >/dev/null || exit 1
        hash_clip() { sha256sum; }
        write_clip() { wl-copy --type 'text/plain;charset=utf-8'; }
        read_clip() { wl-paste --no-newline --type text; }
        clear_clip() { wl-copy --clear; }
    "#,
        r#"
        hash_clip() { sha256sum; }
        write_clip() { xclip -selection clipboard -in; }
        read_clip() { xclip -selection clipboard -out; }
        clear_clip() { write_clip </dev/null; }
    "#,
    ];
    for backend in backends {
        let mut cmd = Command::new("/bin/bash");
        cmd.process_group(0)
            .args(["-p", "-c"])
            .arg(format!("{backend}\n{UNIX_WORKER}"));
        if let Ok(child) = worker(text, &mut cmd) {
            return Ok(child);
        }
    }
    anyhow::bail!("не удалось скопировать: проверьте pbcopy/pbpaste, wl-copy/wl-paste или xclip")
}

#[cfg(windows)]
fn start(text: &str) -> Result<Child> {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new("powershell.exe");
    cmd.creation_flags(0x08000000) // CREATE_NO_WINDOW
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-STA",
            "-Command",
            r#"
        $ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.Windows.Forms
        $reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.Encoding]::UTF8)
        $expected = $reader.ReadLine()
        $text = $reader.ReadToEnd()
        [Windows.Forms.Clipboard]::SetText($text)
        $text = $null
        $output = [Console]::OpenStandardOutput()
        $output.WriteByte(43)
        $output.Flush()
        Start-Sleep -Seconds 30
        $bytes = [Text.Encoding]::UTF8.GetBytes([Windows.Forms.Clipboard]::GetText())
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
        if ([BitConverter]::ToString($hash).Replace('-', '') -eq $expected) {
            [Windows.Forms.Clipboard]::Clear()
        }
    "#,
        ]);
    worker(text, &mut cmd)
}

// The digest and text travel only through stdin. Wait for a one-byte
// acknowledgment so a missing or failing writer isn't reported as success.
fn worker(text: &str, command: &mut Command) -> Result<Child> {
    use sha2::{Digest, Sha256};
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("не удалось запустить буфер обмена")?;
    let status = (|| -> Result<()> {
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{:x}", Sha256::digest(text.as_bytes()))?;
        input.write_all(text.as_bytes())?;
        drop(input);
        let mut ready = [0];
        child.stdout.as_mut().unwrap().read_exact(&mut ready)?;
        anyhow::ensure!(ready == *b"+", "ошибка записи");
        Ok(())
    })();
    if let Err(err) = status {
        let _ = child.wait();
        return Err(err.context("не удалось скопировать в буфер обмена"));
    }
    Ok(child)
}

#[cfg(unix)]
const UNIX_WORKER: &str = r#"
hash_clip </dev/null >/dev/null || exit 1
IFS= read -r expected || exit 1
write_clip >/dev/null || exit 1
printf +
sleep 30 || exit 1
set -o pipefail
actual=$(read_clip | hash_clip) || exit 1
[[ ${actual%% *} == "$expected" ]] && clear_clip
"#;
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn rejects_nul_before_invoking_any_backend() {
        assert!(copy("\0").is_err());
    }

    fn fake(read: &str) -> Result<String> {
        let script = format!(
            r#"
            hash_clip() {{ if command -v sha256sum >/dev/null; then sha256sum; else /usr/bin/shasum -a 256; fi; }}
            write_clip() {{ IFS= read -r -d '' value || [[ -n "$value" ]]; }}
            read_clip() {{ {read}; }}
            clear_clip() {{ printf cleared; }}
            sleep() {{ test "$1" = 30 || exit 1; }}
            {UNIX_WORKER}
        "#
        );
        let child = worker(
            "тест '$()\n\n",
            Command::new("/bin/bash").args(["-p", "-c"]).arg(script),
        )?;
        Ok(String::from_utf8(child.wait_with_output()?.stdout)?)
    }

    #[test]
    fn preserves_changed_content_and_failed_reads() {
        assert_eq!(fake(r#"printf %s "${value%?}""#).unwrap(), "");
        assert_eq!(fake(r#"printf %s "$value"; false"#).unwrap(), "");
    }

    #[test]
    fn clears_exact_match_including_trailing_newlines() {
        assert_eq!(fake(r#"printf %s "$value""#).unwrap(), "cleared");
    }
}
