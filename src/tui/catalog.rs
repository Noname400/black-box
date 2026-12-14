//! One catalog for adding, editing, filtering and searching records.
use super::*;
#[derive(Clone, Copy, Debug)]
pub(super) struct Template {
    pub group: &'static str,
    pub kind: &'static str,
    pub title: &'static str,
    pub secret: &'static str,
    pub fields: &'static [&'static str],
}
const ACC: &str = "Аккаунты и доступ";
const DEV: &str = "Разработка";
const OPS: &str = "Серверы и сети";
const KEYS: &str = "Ключи и кошельки";
const LIFE: &str = "Личное и документы";
const WORK: &str = "Заметки и работа";
pub(super) const GROUPS: [&str; 6] = [ACC, DEV, OPS, KEYS, LIFE, WORK];
macro_rules! template {
    ($group:ident, $kind:literal, $title:literal, $secret:literal, $($field:literal),*) => {
        Template {
            group: $group, kind: $kind, title: $title, secret: $secret,
            fields: &[$($field),*],
        }
    };
}
pub(super) const TEMPLATES: &[Template] = &[
    template!(
        ACC,
        "password",
        "Сайт или приложение",
        "Пароль",
        "login",
        "url"
    ),
    template!(ACC, "mail", "Почта", "Пароль", "login", "url"),
    template!(
        ACC,
        "recovery",
        "Резервные коды",
        "Коды восстановления",
        "Сервис",
        "login"
    ),
    template!(ACC, "pin", "PIN-код", "PIN-код", "Устройство"),
    template!(
        DEV,
        "api",
        "API-ключ или токен",
        "Ключ или токен",
        "Сервис",
        "Проект",
        "Окружение"
    ),
    template!(
        DEV,
        "git",
        "Git-репозиторий",
        "Токен доступа",
        "Репозиторий",
        "login"
    ),
    template!(
        DEV,
        "db",
        "База данных",
        "Пароль или строка подключения",
        "Хост",
        "Порт",
        "База",
        "login"
    ),
    template!(
        DEV,
        "env",
        "Переменные .env",
        "Содержимое .env",
        "Проект",
        "Окружение"
    ),
    template!(DEV, "snippet", "Фрагмент кода", "Код", "Язык", "Проект"),
    template!(
        DEV,
        "webhook",
        "Webhook",
        "Секретный URL",
        "Сервис",
        "Проект"
    ),
    template!(
        OPS,
        "server",
        "Сервер / SSH / RDP",
        "Пароль или ключ",
        "Хост",
        "Порт",
        "login",
        "Проект"
    ),
    template!(
        OPS,
        "vpn",
        "VPN",
        "Пароль или конфигурация",
        "Хост",
        "login"
    ),
    template!(OPS, "wifi", "Wi-Fi", "Пароль сети", "SSID", "Место"),
    template!(OPS, "router", "Роутер или NAS", "Пароль", "Хост", "login"),
    template!(
        OPS,
        "cloud",
        "Облачный сервис",
        "Секретный ключ",
        "Провайдер",
        "Проект",
        "login"
    ),
    template!(KEYS, "private-key", "Приватный ключ", "Ключ", "Назначение"),
    template!(
        KEYS,
        "wallet",
        "Кошелёк",
        "Приватный ключ",
        "Сеть",
        "Публичный адрес"
    ),
    template!(
        KEYS,
        "phrase",
        "Фраза восстановления",
        "Фраза",
        "Назначение"
    ),
    template!(
        KEYS,
        "cert",
        "Сертификат",
        "Содержимое PEM",
        "Домен",
        "Срок действия"
    ),
    template!(
        LIFE,
        "document",
        "Документ",
        "Номер или данные документа",
        "Тип документа",
        "Срок действия"
    ),
    template!(
        LIFE,
        "account",
        "Банковские реквизиты",
        "Реквизиты счёта",
        "Банк",
        "Валюта"
    ),
    template!(
        LIFE,
        "insurance",
        "Страховой полис",
        "Данные полиса",
        "Организация",
        "Срок действия"
    ),
    template!(
        LIFE,
        "contact",
        "Личный контакт",
        "Контактные данные",
        "Организация"
    ),
    template!(WORK, "note", "Защищённая заметка", "Текст заметки", "Тема"),
    template!(
        WORK,
        "license",
        "Лицензия ПО",
        "Ключ активации",
        "Продукт",
        "Срок действия"
    ),
    template!(
        WORK,
        "command",
        "Команда или скрипт",
        "Текст команды",
        "Проект",
        "ОС"
    ),
    template!(WORK, "link", "Закрытая ссылка", "Ссылка", "Тема"),
];
pub(super) fn find(kind: &str) -> Option<&'static Template> {
    let kind = if kind == "passphrase" {
        "password"
    } else {
        kind
    };
    TEMPLATES.iter().find(|t| t.kind == kind)
}
pub(super) fn group(kind: &str) -> &'static str {
    match kind {
        "sol" | "eth" | "btc" | "ssh" | "key" => KEYS,
        _ => find(kind).map_or("Другие", |t| t.group),
    }
}
pub(super) fn title(kind: &str) -> &str {
    find(kind).map_or(kind, |t| t.title)
}
pub(super) fn secret(kind: &str) -> &str {
    find(kind).map_or("Секрет", |t| t.secret)
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Scope {
    #[default]
    All,
    Favorites,
    Group(&'static str),
}
impl Scope {
    pub fn accepts(self, e: &Entry) -> bool {
        match self {
            Self::All => true,
            Self::Favorites => e.favorite,
            Self::Group(g) => group(&e.kind) == g,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Мои записи",
            Self::Favorites => "Избранное",
            Self::Group(g) => g,
        }
    }
}
pub(super) fn matches(e: &Entry, q: &str) -> bool {
    [&e.name, &e.kind, title(&e.kind), group(&e.kind)]
        .iter()
        .any(|s| s.to_lowercase().contains(q))
        || e.fields.iter().any(|(k, v)| {
            !vault::is_sensitive_field(k)
                && (k == "note" || find(&e.kind).is_some_and(|t| t.fields.contains(&k.as_str())))
                && v.to_lowercase().contains(q)
        })
}
