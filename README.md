# black-box

Консольный менеджер секретов на Rust: генератор паролей и passphrase, генератор крипто-ключей Solana / Bitcoin / Ethereum (в том числе из общей BIP39-мнемоники), конвертер приватников между форматами и зашифрованное хранилище `~/.blackbox`.

## Установка

```sh
cargo install --path .
# или
cargo build --release && ./target/release/blackbox
```

## Быстрый старт

Основной режим — **интерактивный TUI**: просто запусти `blackbox` без параметров и выбирай действия в окне меню (пароли, кошельки, SSH-ключи, seed, конвертер, хранилище). Навигация ↑/↓ или j/k, Enter — выполнить, ←/→ — менять параметр (длина, монета, мнемоника), PgUp/PgDn — журнал, q/Esc — выход. Секреты спрашиваются скрыто; Enter = значение по умолчанию.

Для скриптов те же действия доступны параметрами:

```sh
blackbox                        # интерактивное меню
blackbox pw gen 20                 # криптостойкий пароль
blackbox pw gen --words 5          # passphrase (4 слова × 11 бит + сепаратор)
blackbox gen sol --n 3 --save mykeys   # 3 кошелька Solana из одной мнемоники, в vault
blackbox gen eth --mnemonic --strength 24  # мнемоника 24 слова (256 бит)
blackbox gen ssh --name myvps --out ~/.ssh/id_ed25519_myvps --save vps  # SSH-ключ ed25519
blackbox key <hex|base58|base64|[байты]|мнемоника>  # конвертер форматов
blackbox store ls                  # список записей (секреты скрыты)
blackbox store get gmail --reveal  # показать секрет
```

## Криптография

- **Пароли/passphrase**: CSPRNG (`rand::thread_rng`), равномерная выборка без modulo bias.
- **Кошельки**: secp256k1 (BTC/ETH, BIP32, WIF, bech32, EIP-55) и ed25519 (Solana, SLIP-0010). BIP39-сид через PBKDF2-HMAC-SHA512. Генерация secp256k1-ключей — с проверкой валидности диапазона кривой.
- **Хранилище**: Argon2id (64 MiB, 3 итерации, 4 потока) → XChaCha20-Poly1305. Свежие salt и nonce на каждую запись. Файл: `BLKX|VERSION|salt(16)|nonce(24)|ciphertext`. Формат v1 читается (обратная совместимость), новые записи всегда v2.

## Хранилище и бэкапы

- Запись атомарная: tmp-файл → `fsync` → `rename`. Перед каждой перезаписью — ротация бэкапов `vault.blk.bak1…bak3`.
- Права: `~/.blackbox` — `0700`, vault и бэкапы — `0600`.
- Мастер-пароль нигде не хранится. Забыл = потеряно.
- Мнемоники и другие чувствительные поля скрыты в `store get`/`store export` без `--reveal`/`--with-secrets`.
- `--copy` кладёт секрет в буфер обмена и **очищает буфер через 30 секунд**.

## Безопасность: что нужно знать

- `BLACKBOX_MASTER` (мастер-пароль в окружении) виден в окружении процесса — используй осознанно.
- Секрет, переданный аргументом (`store add --secret ...`, `key <ключ>`), остаётся в истории shell — CLI предупреждает об этом.
- `store export --with-secrets` печатает секреты в stdout — не отправляй туда, где stdout пишется в лог.

## Development

```sh
cargo test          # 17 тестов, включая канонические векторы BIP32/SLIP-0010/BIP173/EIP-55/RFC 8032
cargo clippy --all-targets -- -D warnings
cargo fmt
```

## LICENSE

MIT — см. [LICENSE](LICENSE).
