//! Генерация обычных паролей и passphrase (криптостойкий CSPRNG из rand/ChaCha).

use anyhow::{bail, Result};
use rand::seq::SliceRandom;
use rand::Rng;

use crate::wordlist::WORDS;

pub const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
pub const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const DIGITS: &str = "0123456789";
pub const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/~";

#[derive(Clone, Copy, Debug)]
pub struct PwOpts {
    pub len: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

fn active_sets(o: &PwOpts) -> Vec<&'static str> {
    let mut sets = Vec::new();
    if o.lower {
        sets.push(LOWER);
    }
    if o.upper {
        sets.push(UPPER);
    }
    if o.digits {
        sets.push(DIGITS);
    }
    if o.symbols {
        sets.push(SYMBOLS);
    }
    if sets.is_empty() {
        sets.extend([LOWER, UPPER, DIGITS]);
    }
    sets
}

pub fn pool_size(o: &PwOpts) -> usize {
    active_sets(o).iter().map(|s| s.len()).sum()
}

pub fn entropy_bits(o: &PwOpts) -> f64 {
    (o.len as f64) * (pool_size(o) as f64).log2()
}

/// Генерирует пароль с гарантией включения каждого включённого класса символов.
pub fn generate(o: &PwOpts) -> Result<String> {
    if o.len < 8 {
        bail!(
            "длина {o_len} < 8 — слишком короткий; для запоминаемого используйте --words N",
            o_len = o.len
        );
    }
    if o.len > 256 {
        bail!("максимальная длина 256");
    }
    let sets = active_sets(o);
    let pool: Vec<char> = sets.concat().chars().collect();
    let mut rng = rand::thread_rng();

    // по одному символу из каждого класса, затем дозаполнение пулом, затем перемешивание
    let mut out: Vec<char> = sets
        .iter()
        .filter_map(|s| s.chars().collect::<Vec<char>>().choose(&mut rng).copied())
        .collect();
    while out.len() < o.len {
        out.push(*pool.choose(&mut rng).unwrap());
    }
    out.truncate(o.len);
    out.shuffle(&mut rng);
    Ok(out.into_iter().collect())
}

/// Passphrase: N случайных слов из списка BIP39 (≈11 бит на слово).
pub fn generate_passphrase(words: usize, sep: &str) -> Result<String> {
    if !(3..=24).contains(&words) {
        bail!("количество слов должно быть 3..24");
    }
    let mut rng = rand::thread_rng();
    let parts: Vec<String> = (0..words)
        .map(|_| {
            let w = WORDS[rng.gen_range(0..WORDS.len())];
            if rng.gen_bool(0.5) {
                let mut c = w.chars();
                match (c.next(), c.as_str()) {
                    (Some(f), rest) => format!("{}{}", f.to_uppercase(), rest),
                    _ => w.to_string(),
                }
            } else {
                w.to_string()
            }
        })
        .collect();
    Ok(parts.join(sep))
}

pub fn passphrase_entropy_bits(words: usize) -> f64 {
    // 11 бит на слово + ~1 бит на регистр каждого слова
    words as f64 * 12.0
}

/// Грубая оценка энтропии готовой строки по используемому алфавиту.
/// Для строк из одних строчных букв ставим потолок ~4.1 бит/символ: алфавитная
/// оценка без него сильно переоценивает типичные human-пароли.
pub fn estimate_entropy(pass: &str) -> f64 {
    if pass.is_empty() {
        return 0.0;
    }
    let chars: Vec<char> = pass.chars().collect();
    let has_lower = chars.iter().any(|c| c.is_ascii_lowercase());
    let has_upper = chars.iter().any(|c| c.is_ascii_uppercase());
    let has_digit = chars.iter().any(|c| c.is_ascii_digit());
    let has_symbol = chars.iter().any(|c| !c.is_alphanumeric());
    let mut pool = 0usize;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 27;
    }
    if pool == 0 {
        pool = 1;
    }
    let mut bits = (chars.len() as f64) * (pool as f64).log2();
    if has_lower && !has_upper && !has_digit && !has_symbol {
        bits = bits.min((chars.len() as f64) * 4.1);
    }
    bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_each_class() {
        let o = PwOpts {
            len: 24,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        };
        for _ in 0..20 {
            let p = generate(&o).unwrap();
            assert_eq!(p.chars().count(), 24);
            assert!(p.chars().any(|c| LOWER.contains(c)));
            assert!(p.chars().any(|c| UPPER.contains(c)));
            assert!(p.chars().any(|c| DIGITS.contains(c)));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
        }
    }

    #[test]
    fn passphrase_shape() {
        let p = generate_passphrase(5, "-").unwrap();
        assert_eq!(p.split('-').count(), 5);
        assert!(p.chars().all(|c| c.is_ascii_alphabetic() || c == '-'));
    }

    #[test]
    fn rejects_short() {
        let o = PwOpts {
            len: 4,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        };
        assert!(generate(&o).is_err());
    }
}
