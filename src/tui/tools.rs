use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tool {
    Uuid,
    Hash,
    B64,
    UnB64,
    Hex,
    UnHex,
    Json,
    Compact,
}
use Tool::*;
pub(super) const ALL: [(Tool, &str); 8] = [
    (Uuid, "UUID v4"),
    (Hash, "SHA-256 текста"),
    (B64, "Текст → Base64"),
    (UnB64, "Base64 → текст"),
    (Hex, "Текст → Hex"),
    (UnHex, "Hex → текст"),
    (Json, "Форматировать JSON"),
    (Compact, "Сжать JSON"),
];
impl Tool {
    pub fn title(self) -> &'static str {
        ALL.iter().find(|(k, _)| *k == self).unwrap().1
    }
    pub fn apply(self, value: &str) -> Result<Entry> {
        let secret = match self {
            Uuid => {
                let mut b = rand::random::<[u8; 16]>();
                b[6] = (b[6] & 15) | 64;
                b[8] = (b[8] & 63) | 128;
                let s = hex::encode(b);
                format!(
                    "{}-{}-{}-{}-{}",
                    &s[..8],
                    &s[8..12],
                    &s[12..16],
                    &s[16..20],
                    &s[20..]
                )
            }
            Hash => hex::encode(Sha256::digest(value.as_bytes())),
            B64 => STANDARD.encode(value),
            Hex => hex::encode(value),
            UnB64 | UnHex => {
                let raw = if self == UnB64 {
                    STANDARD
                        .decode(value.trim())
                        .map_err(|_| anyhow::anyhow!("Некорректный Base64"))?
                } else {
                    hex::decode(value.trim()).map_err(|_| anyhow::anyhow!("Некорректный Hex"))?
                };
                String::from_utf8(raw)
                    .map_err(|_| anyhow::anyhow!("Данные не являются текстом UTF-8"))?
            }
            Json | Compact => {
                let data: serde_json::Value = serde_json::from_str(value).map_err(|e| {
                    anyhow::anyhow!("Ошибка JSON: строка {}, столбец {}", e.line(), e.column())
                })?;
                if self == Json {
                    serde_json::to_string_pretty(&data)?
                } else {
                    serde_json::to_string(&data)?
                }
            }
        };
        ensure!(
            !secret.is_empty()
                && secret
                    .chars()
                    .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')),
            "Пустой результат или управляющие символы"
        );
        Ok(Entry {
            kind: "snippet".into(),
            secret,
            ..Default::default()
        })
    }
}
