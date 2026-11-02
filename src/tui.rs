//! TUI black-box: «крутая консоль» на ratatui.
//!
//! Два экрана: генерация/инструменты с карточкой параметров и панелью
//! результата, и браузер хранилища — список записей с заметками и деталями.
//! Действия выполняются через собственный CLI (дочерний процесс), поэтому
//! проверенная логика не дублируется.

use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute, terminal,
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use std::io::{self, IsTerminal, Write};
use std::process::{Command, Output, Stdio as ProcStdio};

type Term = Terminal<CrosstermBackend<io::Stdout>>;

// ─────────────────────────── палитра ───────────────────────────

const PINK: Color = Color::Rgb(255, 105, 180);
const CYAN: Color = Color::Rgb(120, 215, 255);
const GREEN: Color = Color::Rgb(130, 235, 160);
const YELLOW: Color = Color::Rgb(255, 210, 120);
const RED: Color = Color::Rgb(255, 110, 110);
const DIM: Color = Color::Rgb(128, 128, 140);
const SEL_BG: Color = Color::Rgb(58, 32, 52);
const SEL_FG: Color = Color::Rgb(255, 225, 240);

// ─────────────────────────── модель ───────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pw,
    Wallet,
    Ssh,
    Seed,
    Convert,
    Vault,
    StoreSearch,
    StoreExport,
    StoreHint,
    StorePasswd,
    StoreInit,
    Doctor,
}

struct Row {
    group: Option<&'static str>,
    kind: Option<Kind>,
    title: &'static str,
    desc: &'static str,
    hint: &'static str,
}

fn rows() -> Vec<Row> {
    macro_rules! item {
        ($kind:expr, $title:expr, $desc:expr, $hint:expr) => {
            Row {
                group: None,
                kind: Some($kind),
                title: $title,
                desc: $desc,
                hint: $hint,
            }
        };
    }
    macro_rules! group {
        ($name:expr) => {
            Row {
                group: Some($name),
                kind: None,
                title: "",
                desc: "",
                hint: "",
            }
        };
    }
    vec![
        group!("ГЕНЕРАЦИЯ"),
        item!(
            Kind::Pw,
            "Пароль",
            "Криптостойкий пароль. Настроить длину и набор символов можно прямо здесь, passphrase — слова BIP39. После генерации спросит имя и комментарий для сохранения.",
            "←→ длина · s спецсимволы · d цифры · u заглавные · p passphrase · enter"
        ),
        item!(
            Kind::Wallet,
            "Кошелёк SOL / BTC / ETH",
            "Крипто-ключи по стандартам BIP32/BIP44 и SLIP-10, в том числе из новой BIP39-мнемоники. Имя сохранит их в хранилище — потом смотри в «Записях хранилища».",
            "←→ число ключей · c монета · m мнемоника · s слов · enter — имя для сохранения"
        ),
        item!(
            Kind::Ssh,
            "SSH-ключ для сервера",
            "ed25519 в OpenSSH-формате: приватный файл 0600 и .pub для authorized_keys.",
            "enter — имя · файлы в ~/.ssh/keys/<имя>.pk и .pk.pub"
        ),
        item!(
            Kind::Seed,
            "Случайный seed",
            "Сырые случайные байты в разных представлениях — для seed, ключей и заметок.",
            "←→ длина в байтах · enter сгенерировать"
        ),
        group!("ХРАНИЛИЩЕ"),
        item!(
            Kind::Vault,
            "Записи хранилища",
            "Браузер сохранённых паролей и ключей: просмотр, копирование, добавление (a), удаление (d), фильтр, бэкап.",
            "enter — открыть · внутри: ↑↓, r — секрет, c — копировать, a — добавить, d — удалить, / — фильтр, b — бэкап · V — другое хранилище"
        ),
        item!(
            Kind::StoreSearch,
            "Поиск",
            "Поиск по имени, типу и комментарию.",
            "enter — запрос"
        ),
        item!(
            Kind::StoreExport,
            "Экспорт JSON",
            "Выгружает хранилище в JSON; секреты скрыты.",
            "enter — экспорт"
        ),
        item!(
            Kind::StoreHint,
            "Подсказка к паролю",
            "Текст, который показывается при вводе пароля и помогает вспомнить. Хранится открыто рядом с хранилищем.",
            "enter — задать текст (пусто = удалить)"
        ),
        item!(
            Kind::StorePasswd,
            "Сменить мастер-пароль",
            "Меняет мастер-пароль. Ввод идёт в обычном терминале — TUI временно свернётся.",
            "enter — свернуть TUI и сменить пароль"
        ),
        item!(
            Kind::StoreInit,
            "Создать хранилище",
            "Инициализирует ~/.blackbox новым мастер-паролем (Argon2id + XChaCha20-Poly1305).",
            "enter — придумать мастер-пароль"
        ),
        group!("ИНСТРУМЕНТЫ"),
        item!(
            Kind::Convert,
            "Приватник → все форматы",
            "Принимает hex, base58, base64, JSON-массив, WIF или мнемонику; показывает все форматы.",
            "enter — ввести ключ (скрыто)"
        ),
        item!(
            Kind::Doctor,
            "Диагностика",
            "Проверяет окружение: хранилище, права файлов, буфер обмена, версию.",
            "enter — запустить doctor"
        ),
    ]
}

#[derive(Clone)]
struct Settings {
    pw_len: usize,
    pw_symbols: bool,
    pw_digits: bool,
    pw_upper: bool,
    pw_words: usize, // 0 = обычный пароль
    coin: usize,     // 0 sol, 1 btc, 2 eth
    wallet_count: usize,
    wallet_mnemonic: bool,
    strength: usize, // 12 | 15 | 18 | 21 | 24
    seed_len: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            pw_len: 20,
            pw_symbols: true,
            pw_digits: true,
            pw_upper: true,
            pw_words: 0,
            coin: 0,
            wallet_count: 1,
            wallet_mnemonic: false,
            strength: 12,
            seed_len: 32,
        }
    }
}

#[derive(Clone, Copy)]
enum Tone {
    Secret,
    Head,
    Ok,
    Warn,
    Err,
    Info,
}

struct VEntry {
    name: String,
    kind: String,
    created: String,
    note: String,
    secret: String,
    fields: Vec<(String, String)>,
}

#[derive(Default)]
struct VaultState {
    entries: Vec<VEntry>,
    selected: usize,
    reveal: bool,
    loaded: bool,
    filter: String,
}

impl VaultState {
    fn visible(&self) -> Vec<&VEntry> {
        let f = self.filter.trim().to_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                f.is_empty()
                    || e.name.to_lowercase().contains(&f)
                    || e.kind.to_lowercase().contains(&f)
                    || e.note.to_lowercase().contains(&f)
            })
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GenKind {
    Pw,
    Wallet,
    Ssh,
    Seed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    GenName,
    GenNote,
    AddName,
    AddSecret,
    AddNote,
    Search,
    Filter,
    InitPass,
    VaultName,
    HintText,
    ConvertKey,
}

struct InputState {
    flow: Flow,
    label: &'static str,
    value: String,
    secret: bool,
    name: String,
    note: String,
    secret_value: String,
}

enum Pending {
    Store {
        args: Vec<String>,
        stdin: Option<String>,
        reload: bool,
    },
    LoadVault,
    Unlock,
}

struct MasterState {
    value: String,
    pending: Pending,
}

#[derive(Clone)]
enum ConfirmAction {
    RemoveEntry(String),
    CreateVault(String),
}

struct ConfirmState {
    title: String,
    action: ConfirmAction,
}

enum Popup {
    None,
    Input(InputState),
    Master(MasterState),
    Confirm(ConfirmState),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Home,
    Vault,
}

pub struct App {
    rows: Vec<Row>,
    selected: usize,
    screen: Screen,
    popup: Popup,
    result: Vec<(Tone, String)>,
    result_scroll: usize,
    password: Option<String>,
    gen_pending: Option<GenKind>,
    settings: Settings,
    vault: VaultState,
    master: Option<String>,
    status: String,
    running: bool,
}

impl App {
    fn new() -> Self {
        let rows = rows();
        let selected = rows.iter().position(|r| r.kind.is_some()).unwrap_or(0);
        Self {
            rows,
            selected,
            screen: Screen::Home,
            popup: Popup::None,
            result: Vec::new(),
            result_scroll: 0,
            password: None,
            gen_pending: None,
            settings: Settings::default(),
            vault: VaultState::default(),
            master: None,
            status: "готов к работе".into(),
            running: true,
        }
    }

    fn run(&mut self) -> Result<()> {
        terminal::enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, terminal::EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let mut term = Terminal::new(backend)?;
        term.clear()?;

        // Пароль спрашивается один раз за сессию: сразу при входе, если хранилище есть.
        if let Ok(m) = std::env::var("BLACKBOX_MASTER") {
            if !m.is_empty() {
                self.master = Some(m);
            }
        }
        if self.master.is_none() && crate::vault::vault_exists(&crate::vault::vault_name()) {
            self.popup = Popup::Master(MasterState {
                value: String::new(),
                pending: Pending::Unlock,
            });
        }

        let res = self.event_loop(&mut term);
        terminal::disable_raw_mode()?;
        execute!(term.backend_mut(), terminal::LeaveAlternateScreen)?;
        term.show_cursor()?;
        res
    }

    fn event_loop(&mut self, term: &mut Term) -> Result<()> {
        while self.running {
            term.draw(|f| self.ui(f))?;
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    self.on_key(term, key)?;
                }
            }
        }
        Ok(())
    }

    // ─────────────────────── клавиши ───────────────────────

    fn on_key(&mut self, term: &mut Term, key: KeyEvent) -> Result<()> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.running = false;
            return Ok(());
        }
        if !matches!(self.popup, Popup::None) {
            let popup = std::mem::replace(&mut self.popup, Popup::None);
            match popup {
                Popup::Input(mut st) => match key.code {
                    KeyCode::Esc => {}
                    KeyCode::Enter => self.submit_input(st)?,
                    KeyCode::Backspace => {
                        st.value.pop();
                        self.popup = Popup::Input(st);
                    }
                    KeyCode::Char(c) => {
                        st.value.push(c);
                        self.popup = Popup::Input(st);
                    }
                    _ => self.popup = Popup::Input(st),
                },
                Popup::Master(mut st) => match key.code {
                    KeyCode::Esc => {}
                    KeyCode::Enter => {
                        if st.value.len() < 8 {
                            self.status = "⚠ мастер-пароль короче 8 символов".into();
                            st.value.clear();
                            self.popup = Popup::Master(st);
                        } else {
                            self.master = Some(std::mem::take(&mut st.value));
                            match st.pending {
                                Pending::LoadVault => self.refresh_vault(true),
                                Pending::Unlock => {
                                    self.refresh_vault(false);
                                    if self.master.is_none() {
                                        self.status = "⚠ неверный пароль — попробуй ещё раз".into();
                                        self.popup = Popup::Master(MasterState {
                                            value: String::new(),
                                            pending: Pending::Unlock,
                                        });
                                    }
                                }
                                Pending::Store {
                                    args,
                                    stdin,
                                    reload,
                                } => {
                                    self.run_store_now(args, stdin, reload);
                                }
                            }
                        }
                    }
                    KeyCode::Backspace => {
                        st.value.pop();
                        self.popup = Popup::Master(st);
                    }
                    KeyCode::Char(c) => {
                        st.value.push(c);
                        self.popup = Popup::Master(st);
                    }
                    _ => self.popup = Popup::Master(st),
                },
                Popup::Confirm(st) => match key.code {
                    KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('д') => match st.action {
                        ConfirmAction::RemoveEntry(name) => self.delete_entry(name),
                        ConfirmAction::CreateVault(name) => self.start_init(name),
                    },
                    _ => {}
                },
                Popup::None => {}
            }
            return Ok(());
        }
        match self.screen {
            Screen::Home => self.on_key_home(term, key)?,
            Screen::Vault => self.on_key_vault(key)?,
        }
        Ok(())
    }

    fn on_key_home(&mut self, term: &mut Term, key: KeyEvent) -> Result<()> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('s') {
            self.start_gen(GenKind::Pw);
            return Ok(());
        }
        match key.code {
            KeyCode::Char('q') => self.running = false,
            KeyCode::Esc => {
                if self.result.is_empty() {
                    self.running = false;
                } else {
                    self.clear_result();
                }
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Left | KeyCode::Char('h') => self.adjust(-1),
            KeyCode::Right | KeyCode::Char('l') => self.adjust(1),
            KeyCode::PageUp => {
                self.result_scroll =
                    (self.result_scroll + 5).min(self.result.len().saturating_sub(1))
            }
            KeyCode::PageDown => self.result_scroll = self.result_scroll.saturating_sub(5),
            KeyCode::Char('V') => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::VaultName,
                    label: "имя хранилища (personal / team / ...)",
                    value: String::new(),
                    secret: false,
                    name: String::new(),
                    note: String::new(),
                    secret_value: String::new(),
                });
            }
            KeyCode::Char(c) => self.toggle(c),
            KeyCode::Enter => self.activate(term)?,
            _ => {}
        }
        Ok(())
    }

    fn toggle(&mut self, c: char) {
        match self.current_kind() {
            Some(Kind::Pw) => match c {
                's' => self.settings.pw_symbols = !self.settings.pw_symbols,
                'd' => self.settings.pw_digits = !self.settings.pw_digits,
                'u' => self.settings.pw_upper = !self.settings.pw_upper,
                'p' => self.settings.pw_words = if self.settings.pw_words > 0 { 0 } else { 5 },
                'c' => {
                    if let Some(p) = self.password.clone() {
                        match copy_text(&p) {
                            Ok(()) => self.status = "✓ пароль скопирован".into(),
                            Err(e) => self.status = format!("✗ буфер обмена: {e}"),
                        }
                    } else {
                        self.status = "⚠ сначала сгенерируй пароль (enter)".into();
                    }
                }
                _ => {}
            },
            Some(Kind::Wallet) => match c {
                'c' => self.settings.coin = (self.settings.coin + 1) % 3,
                'm' => self.settings.wallet_mnemonic = !self.settings.wallet_mnemonic,
                's' => {
                    let opts = [12usize, 15, 18, 21, 24];
                    let idx = opts
                        .iter()
                        .position(|&x| x == self.settings.strength)
                        .unwrap_or(0);
                    self.settings.strength = opts[(idx + 1) % opts.len()];
                }
                _ => {}
            },
            Some(Kind::Vault) if c == 'a' => self.start_add(),
            _ => {}
        }
    }

    fn on_key_vault(&mut self, key: KeyEvent) -> Result<()> {
        let visible_len = self.vault.visible().len();
        match key.code {
            KeyCode::Char('q') => self.running = false,
            KeyCode::Esc => {
                if self.vault.filter.is_empty() {
                    self.screen = Screen::Home;
                    self.clear_result();
                } else {
                    self.vault.filter.clear();
                    self.vault.selected = 0;
                }
            }
            KeyCode::Char('/') => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::Filter,
                    label: "фильтр по имени/типу/комментарию (пусто = сбросить)",
                    value: self.vault.filter.clone(),
                    secret: false,
                    name: String::new(),
                    note: String::new(),
                    secret_value: String::new(),
                });
            }
            KeyCode::Char('b') => {
                self.run_and_show(vec!["store".into(), "backup".into()], None);
                self.status = "✓ бэкап создан (см. <хранилище>/backups)".into();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if visible_len > 0 {
                    self.vault.selected = (self.vault.selected + 1).min(visible_len - 1);
                    self.vault.reveal = false;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.vault.selected = self.vault.selected.saturating_sub(1);
                self.vault.reveal = false;
            }
            KeyCode::Enter | KeyCode::Char('r') | KeyCode::Char(' ') => {
                self.vault.reveal = !self.vault.reveal;
            }
            KeyCode::Char('c') => self.copy_selected(),
            KeyCode::Char('d') => {
                if let Some(e) = self.vault.visible().get(self.vault.selected) {
                    let name = e.name.clone();
                    self.popup = Popup::Confirm(ConfirmState {
                        title: format!("удалить запись «{name}»? enter/y — да, esc — нет"),
                        action: ConfirmAction::RemoveEntry(name),
                    });
                }
            }
            KeyCode::Char('V') => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::VaultName,
                    label: "имя хранилища (personal / team / ...)",
                    value: String::new(),
                    secret: false,
                    name: String::new(),
                    note: String::new(),
                    secret_value: String::new(),
                });
            }
            KeyCode::Char('a') => self.start_add(),
            _ => {}
        }
        Ok(())
    }

    fn copy_selected(&mut self) {
        let visible = self.vault.visible();
        let Some(e) = visible.get(self.vault.selected) else {
            return;
        };
        let (secret, name) = (e.secret.clone(), e.name.clone());
        match copy_text(&secret) {
            Ok(()) => self.status = format!("✓ скопировано: {name}"),
            Err(e) => self.status = format!("✗ буфер обмена: {e}"),
        }
    }

    fn move_sel(&mut self, dir: i32) {
        let mut i = self.selected as i32 + dir;
        while i >= 0 && i < self.rows.len() as i32 {
            if let Some(kind) = self.rows[i as usize].kind {
                self.selected = i as usize;
                self.clear_result();
                if kind != Kind::Vault {
                    self.screen = Screen::Home;
                }
                return;
            }
            i += dir;
        }
    }

    fn current_kind(&self) -> Option<Kind> {
        self.rows.get(self.selected).and_then(|r| r.kind)
    }

    fn adjust(&mut self, dir: i32) {
        let Some(kind) = self.current_kind() else {
            return;
        };
        match kind {
            Kind::Pw => {
                if self.settings.pw_words > 0 {
                    let w = self.settings.pw_words as i32 + dir;
                    self.settings.pw_words = w.clamp(3, 12) as usize;
                } else {
                    let l = self.settings.pw_len as i32 + dir * 4;
                    self.settings.pw_len = l.clamp(8, 64) as usize;
                }
            }
            Kind::Wallet => {
                let c = self.settings.wallet_count as i32 + dir;
                self.settings.wallet_count = c.clamp(1, 5) as usize;
            }
            Kind::Seed => {
                let l = self.settings.seed_len as i32 + dir * 8;
                self.settings.seed_len = l.clamp(16, 64) as usize;
            }
            _ => {}
        }
        self.clear_result();
    }

    // ─────────────────────── действия ───────────────────────

    fn activate(&mut self, term: &mut Term) -> Result<()> {
        let Some(kind) = self.current_kind() else {
            return Ok(());
        };
        match kind {
            Kind::Pw => self.gen_password(),
            Kind::Wallet => self.start_gen(GenKind::Wallet),
            Kind::Ssh => self.start_gen(GenKind::Ssh),
            Kind::Seed => self.start_gen(GenKind::Seed),
            Kind::Convert => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::ConvertKey,
                    label: "приватник / мнемоника (скрытый ввод)",
                    value: String::new(),
                    secret: true,
                    name: String::new(),
                    note: String::new(),
                    secret_value: String::new(),
                });
            }
            Kind::Vault => self.open_vault(),
            Kind::StoreSearch => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::Search,
                    label: "поисковый запрос",
                    value: String::new(),
                    secret: false,
                    name: String::new(),
                    note: String::new(),
                    secret_value: String::new(),
                });
            }
            Kind::StoreExport => {
                self.clear_result();
                self.run_store(vec!["store".into(), "export".into()], None, false);
            }
            Kind::StoreHint => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::HintText,
                    label: "подсказка к паролю (пусто = удалить)",
                    value: String::new(),
                    secret: false,
                    name: String::new(),
                    note: String::new(),
                    secret_value: String::new(),
                });
            }
            Kind::StorePasswd => {
                self.run_interactive(term, vec!["store".into(), "passwd".into()]);
            }
            Kind::StoreInit => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::InitPass,
                    label: "новый мастер-пароль (мин. 8 символов)",
                    value: String::new(),
                    secret: true,
                    name: String::new(),
                    note: String::new(),
                    secret_value: String::new(),
                });
            }
            Kind::Doctor => {
                self.clear_result();
                self.run_and_show(vec!["doctor".into()], None);
            }
        }
        Ok(())
    }

    fn start_add(&mut self) {
        self.popup = Popup::Input(InputState {
            flow: Flow::AddName,
            label: "имя новой записи (например, gmail)",
            value: String::new(),
            secret: false,
            name: String::new(),
            note: String::new(),
            secret_value: String::new(),
        });
    }

    fn start_gen(&mut self, kind: GenKind) {
        if kind == GenKind::Pw && self.password.is_none() {
            self.status = "⚠ сначала сгенерируй пароль (enter)".into();
            return;
        }
        self.gen_pending = Some(kind);
        let label = match kind {
            GenKind::Pw => "сохранить пароль? имя записи (пусто = не сохранять)",
            GenKind::Wallet => "имя для сохранения в хранилище (пусто = только показать)",
            GenKind::Ssh => "имя ключа/сервера (файл ~/.ssh/keys/<имя>.pk)",
            GenKind::Seed => "имя для сохранения (пусто = только показать)",
        };
        self.popup = Popup::Input(InputState {
            flow: Flow::GenName,
            label,
            value: String::new(),
            secret: false,
            name: String::new(),
            note: String::new(),
            secret_value: self.password.clone().unwrap_or_default(),
        });
    }

    fn generate(&mut self, kind: GenKind, name: String, note: String) {
        let save = !name.trim().is_empty();
        match kind {
            GenKind::Pw => {
                if !save {
                    self.status = "пароль показан, но не сохранён".into();
                    return;
                }
                let secret = self.password.clone().unwrap_or_default();
                if secret.is_empty() {
                    self.status = "⚠ нечего сохранять".into();
                    return;
                }
                let args = vec![
                    "store".to_string(),
                    "add".to_string(),
                    name,
                    "--kind".to_string(),
                    "password".to_string(),
                    "--note".to_string(),
                    note,
                    "--secret-stdin".to_string(),
                ];
                self.run_store(args, Some(secret), false);
            }
            GenKind::Wallet => {
                let coin = ["sol", "btc", "eth"][self.settings.coin.min(2)];
                let mut args = vec![
                    "gen".to_string(),
                    coin.to_string(),
                    "--n".to_string(),
                    self.settings.wallet_count.to_string(),
                ];
                if self.settings.wallet_mnemonic {
                    args.push("--mnemonic".into());
                    args.push("--strength".into());
                    args.push(self.settings.strength.to_string());
                }
                self.clear_result();
                if save {
                    args.push("--save".into());
                    args.push(name);
                    args.push("--note".into());
                    args.push(note);
                    self.run_store(args, None, false);
                } else {
                    self.run_and_show(args, None);
                }
            }
            GenKind::Ssh => {
                let name = if name.trim().is_empty() {
                    "vps".to_string()
                } else {
                    name
                };
                let out = format!("~/.ssh/keys/{name}.pk");
                let args = vec![
                    "gen".to_string(),
                    "ssh".to_string(),
                    "--name".to_string(),
                    name.clone(),
                    "--out".to_string(),
                    out,
                    "--save".to_string(),
                    name,
                    "--note".to_string(),
                    note,
                ];
                self.clear_result();
                self.run_store(args, None, false);
            }
            GenKind::Seed => {
                let mut args = vec![
                    "gen".to_string(),
                    "key".to_string(),
                    "--len".to_string(),
                    self.settings.seed_len.to_string(),
                ];
                self.clear_result();
                if save {
                    args.push("--save".into());
                    args.push(name);
                    args.push("--note".into());
                    args.push(note);
                    self.run_store(args, None, false);
                } else {
                    self.run_and_show(args, None);
                }
            }
        }
    }

    fn submit_input(&mut self, st: InputState) -> Result<()> {
        match st.flow {
            Flow::GenName => {
                let name = st.value.trim().to_string();
                let Some(kind) = self.gen_pending else {
                    return Ok(());
                };
                if kind == GenKind::Pw {
                    if name.is_empty() {
                        self.gen_pending = None;
                        self.status = "пароль показан, но не сохранён".into();
                    } else {
                        self.popup = Popup::Input(InputState {
                            flow: Flow::GenNote,
                            label: "комментарий (например, личная почта) — можно пусто",
                            value: String::new(),
                            secret: false,
                            name,
                            note: String::new(),
                            secret_value: st.secret_value,
                        });
                    }
                } else if name.is_empty() && kind != GenKind::Ssh {
                    self.gen_pending = None;
                    self.generate(kind, String::new(), String::new());
                } else {
                    let name = if kind == GenKind::Ssh && name.is_empty() {
                        "vps".to_string()
                    } else {
                        name
                    };
                    self.popup = Popup::Input(InputState {
                        flow: Flow::GenNote,
                        label: "комментарий к записи — можно пусто",
                        value: String::new(),
                        secret: false,
                        name,
                        note: String::new(),
                        secret_value: st.secret_value,
                    });
                }
            }
            Flow::GenNote => {
                let note = st.value.trim().to_string();
                let Some(kind) = self.gen_pending else {
                    return Ok(());
                };
                self.gen_pending = None;
                self.generate(kind, st.name, note);
            }
            Flow::ConvertKey => {
                let key = st.value.trim().to_string();
                if key.is_empty() {
                    self.status = "⚠ ключ пустой — отменено".into();
                } else {
                    self.clear_result();
                    self.run_and_show(vec!["key".into(), "--stdin".into()], Some(key));
                }
            }
            Flow::Search => {
                let q = st.value.trim().to_string();
                if q.is_empty() {
                    self.status = "⚠ пустой запрос".into();
                } else {
                    self.clear_result();
                    self.run_store(vec!["store".into(), "search".into(), q], None, false);
                }
            }
            Flow::Filter => {
                self.vault.filter = st.value.trim().to_string();
                self.vault.selected = 0;
                self.vault.reveal = false;
            }
            Flow::InitPass => {
                if st.value.len() < 8 {
                    self.status = "⚠ мастер-пароль короче 8 символов".into();
                    self.popup = Popup::Input(InputState {
                        value: String::new(),
                        ..st
                    });
                } else {
                    if !st.name.is_empty() {
                        std::env::set_var("BLACKBOX_VAULT", &st.name);
                    }
                    self.master = Some(st.value);
                    self.clear_result();
                    let ok = self.run_and_show(vec!["store".into(), "init".into()], None);
                    if ok {
                        self.screen = Screen::Home;
                        self.vault.loaded = false;
                        self.status = "✓ хранилище создано — запиши мнемонику из результата".into();
                    }
                }
            }
            Flow::HintText => {
                let text = st.value.trim().to_string();
                self.clear_result();
                self.run_and_show(
                    vec!["store".into(), "hint".into(), "--set".into(), text],
                    None,
                );
            }
            Flow::VaultName => {
                let name = st.value.trim().to_string();
                self.switch_vault(&name);
            }
            Flow::AddName => {
                let name = st.value.trim().to_string();
                if name.is_empty() {
                    self.status = "⚠ имя не может быть пустым".into();
                    self.popup = Popup::Input(InputState {
                        value: String::new(),
                        ..st
                    });
                } else {
                    self.popup = Popup::Input(InputState {
                        flow: Flow::AddSecret,
                        label: "секрет (пусто = сгенерировать 20 символов)",
                        value: String::new(),
                        secret: true,
                        name,
                        note: String::new(),
                        secret_value: String::new(),
                    });
                }
            }
            Flow::AddSecret => {
                self.popup = Popup::Input(InputState {
                    flow: Flow::AddNote,
                    label: "комментарий к записи (можно пусто)",
                    value: String::new(),
                    secret: false,
                    name: st.name,
                    note: String::new(),
                    secret_value: st.value,
                });
            }
            Flow::AddNote => {
                let mut args = vec![
                    "store".to_string(),
                    "add".to_string(),
                    st.name.clone(),
                    "--kind".to_string(),
                    "password".to_string(),
                    "--note".to_string(),
                    st.value.trim().to_string(),
                ];
                let stdin = if st.secret_value.is_empty() {
                    args.push("--generate".into());
                    args.push("--len".into());
                    args.push("20".into());
                    None
                } else {
                    args.push("--secret-stdin".into());
                    Some(st.secret_value)
                };
                self.clear_result();
                self.vault.loaded = false;
                self.run_store(args, stdin, true);
            }
        }
        Ok(())
    }

    fn open_vault(&mut self) {
        let name = crate::vault::vault_name();
        if !crate::vault::vault_exists(&name) {
            self.popup = Popup::Confirm(ConfirmState {
                title: format!(
                    "хранилище «{name}» не найдено — создать его и задать пароль? enter/y — да, esc — нет"
                ),
                action: ConfirmAction::CreateVault(name),
            });
            return;
        }
        if self.master.is_none() {
            self.popup = Popup::Master(MasterState {
                value: String::new(),
                pending: Pending::LoadVault,
            });
            return;
        }
        self.refresh_vault(true);
    }

    fn start_init(&mut self, name: String) {
        self.popup = Popup::Input(InputState {
            flow: Flow::InitPass,
            label: "новый мастер-пароль (мин. 8 символов)",
            value: String::new(),
            secret: true,
            name,
            note: String::new(),
            secret_value: String::new(),
        });
    }

    fn switch_vault(&mut self, name: &str) {
        if !crate::vault::valid_name(name) {
            self.status = "⚠ имя: буквы, цифры, - и _ (до 40)".into();
            return;
        }
        std::env::set_var("BLACKBOX_VAULT", name);
        self.master = None;
        self.vault = VaultState::default();
        self.screen = Screen::Home;
        self.clear_result();
        self.status = format!("хранилище: {name}");
    }

    fn refresh_vault(&mut self, enter: bool) {
        match self.exec(
            vec!["store".into(), "export".into(), "--with-secrets".into()],
            None,
        ) {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                match serde_json::from_str::<serde_json::Value>(&text) {
                    Ok(v) => {
                        self.vault.entries = parse_entries(&v);
                        self.vault.selected = 0;
                        self.vault.reveal = false;
                        self.vault.loaded = true;
                        if enter {
                            self.screen = Screen::Vault;
                        }
                        self.status = format!("✓ записей: {}", self.vault.entries.len());
                    }
                    Err(e) => {
                        self.fail(format!("не удалось разобрать экспорт: {e}"));
                    }
                }
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if is_auth_error(&err) {
                    self.master = None;
                }
                self.fail(if err.is_empty() {
                    "хранилище недоступно".to_string()
                } else {
                    err
                });
            }
            Err(e) => self.fail(format!("запуск не удался: {e}")),
        }
    }

    fn delete_entry(&mut self, name: String) {
        self.run_store(
            vec!["store".into(), "rm".into(), name, "--yes".into()],
            None,
            true,
        );
    }

    fn run_store(&mut self, args: Vec<String>, stdin: Option<String>, reload: bool) {
        if self.master.is_none() {
            self.popup = Popup::Master(MasterState {
                value: String::new(),
                pending: Pending::Store {
                    args,
                    stdin,
                    reload,
                },
            });
            return;
        }
        self.run_store_now(args, stdin, reload);
    }

    fn run_store_now(&mut self, args: Vec<String>, stdin: Option<String>, reload: bool) {
        let in_vault = self.screen == Screen::Vault;
        if self.run_and_show(args, stdin) {
            self.vault.loaded = false;
            if reload && in_vault {
                self.refresh_vault(false);
            }
        }
    }

    fn gen_password(&mut self) {
        self.clear_result();
        let words = self.settings.pw_words;
        let (pass, meta) = if words > 0 {
            match crate::password::generate_passphrase(words, "-") {
                Ok(p) => {
                    let e = crate::password::passphrase_entropy_bits(words);
                    (p, format!("{words} слов · энтропия ≈ {e:.0} бит"))
                }
                Err(err) => {
                    self.fail(format!("{err}"));
                    return;
                }
            }
        } else {
            let opts = crate::password::PwOpts {
                len: self.settings.pw_len,
                lower: true,
                upper: self.settings.pw_upper,
                digits: self.settings.pw_digits,
                symbols: self.settings.pw_symbols,
            };
            match crate::password::generate(&opts) {
                Ok(p) => {
                    let e = crate::password::entropy_bits(&opts);
                    (
                        p,
                        format!("{} символов · энтропия ≈ {e:.0} бит", self.settings.pw_len),
                    )
                }
                Err(err) => {
                    self.fail(format!("{err}"));
                    return;
                }
            }
        };
        self.password = Some(pass.clone());
        self.push(
            Tone::Head,
            if words > 0 {
                "PASSPHRASE"
            } else {
                "ПАРОЛЬ"
            },
        );
        self.push(Tone::Secret, pass);
        self.push(Tone::Info, meta);
        self.push(
            Tone::Info,
            "ctrl+s — сохранить в хранилище · c — копировать",
        );
        self.status = "✓ сгенерировано".into();
        // сразу предлагаем сохранить: имя → комментарий
        self.start_gen(GenKind::Pw);
    }

    fn exec(&self, args: Vec<String>, stdin_data: Option<String>) -> Result<Output> {
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.args(&args)
            .stdout(ProcStdio::piped())
            .stderr(ProcStdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(ProcStdio::piped());
        } else {
            cmd.stdin(ProcStdio::null());
        }
        if let Some(m) = &self.master {
            cmd.env("BLACKBOX_MASTER", m);
        }
        let mut child = cmd.spawn()?;
        if let Some(data) = stdin_data {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(data.as_bytes());
                let _ = si.write_all(b"\n");
            }
        }
        Ok(child.wait_with_output()?)
    }

    fn run_and_show(&mut self, args: Vec<String>, stdin_data: Option<String>) -> bool {
        match self.exec(args, stdin_data) {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                for line in stdout.lines().chain(stderr.lines()) {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let tone = if line.contains('✓') {
                        Tone::Ok
                    } else if line.contains('⚠') || line.to_lowercase().contains("warning") {
                        Tone::Warn
                    } else if line.contains('✗') || line.starts_with("error") {
                        Tone::Err
                    } else {
                        Tone::Info
                    };
                    self.push(tone, line.trim_end().to_string());
                }
                if out.status.success() {
                    self.status = "✓ готово".into();
                    true
                } else {
                    if is_auth_error(&stderr) {
                        self.master = None;
                    }
                    self.status = "✗ ошибка — смотри результат".into();
                    false
                }
            }
            Err(e) => {
                self.fail(format!("запуск не удался: {e}"));
                false
            }
        }
    }

    fn run_interactive(&mut self, term: &mut Term, args: Vec<String>) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(term.backend_mut(), terminal::LeaveAlternateScreen);
        println!("\n  blackbox {}\n", args.join(" "));
        let status = match std::env::current_exe() {
            Ok(exe) => {
                let mut c = Command::new(exe);
                c.args(&args).stdin(ProcStdio::inherit());
                c.status()
            }
            Err(e) => Err(io::Error::new(io::ErrorKind::NotFound, e.to_string())),
        };
        println!("\n  нажми enter, чтобы вернуться в интерфейс…");
        let mut buf = String::new();
        let _ = io::stdin().read_line(&mut buf);
        self.master = None;
        let _ = execute!(term.backend_mut(), terminal::EnterAlternateScreen);
        let _ = term.clear();
        let _ = terminal::enable_raw_mode();
        self.clear_result();
        match status {
            Ok(s) if s.success() => {
                self.status = "✓ мастер-пароль изменён".into();
            }
            Ok(s) => {
                self.status = format!("✗ код {}", s.code().unwrap_or(-1));
            }
            Err(e) => self.status = format!("✗ запуск не удался: {e}"),
        }
        let _ = term.draw(|f| self.ui(f));
    }

    fn push(&mut self, tone: Tone, text: impl Into<String>) {
        self.result.push((tone, text.into()));
        if self.result.len() > 300 {
            self.result.drain(0..60);
        }
        self.result_scroll = 0;
    }

    fn clear_result(&mut self) {
        self.result.clear();
        self.result_scroll = 0;
    }

    fn fail(&mut self, msg: String) {
        self.push(Tone::Err, msg.clone());
        self.status = format!("✗ {msg}");
    }

    // ─────────────────────── отрисовка ───────────────────────

    fn ui(&mut self, f: &mut Frame) {
        let area = f.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(3),
            ])
            .split(area);

        self.draw_header(f, chunks[0]);
        match self.screen {
            Screen::Home => self.draw_home(f, chunks[1]),
            Screen::Vault => self.draw_vault(f, chunks[1]),
        }
        self.draw_footer(f, chunks[2]);
        self.draw_popup(f);
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(PINK));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let parts = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(20), Constraint::Length(35)])
            .split(inner);

        let logo = Line::from(vec![
            Span::styled(" 🖤 ", Style::default()),
            Span::styled(
                "BLACK BOX",
                Style::default().fg(PINK).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  v{}", env!("CARGO_PKG_VERSION")),
                Style::default().fg(DIM),
            ),
            Span::styled(
                format!("  [{}]", crate::vault::vault_name()),
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  ·  локальный менеджер секретов", Style::default().fg(DIM)),
        ]);
        f.render_widget(Paragraph::new(logo), parts[0]);

        let mut right = Vec::new();
        if self.screen == Screen::Vault {
            right.push(Span::styled(
                "ХРАНИЛИЩЕ  ",
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ));
        }
        let (txt, color) = if self.master.is_some() {
            ("🔓 сессия открыта ", GREEN)
        } else {
            ("🔒 закрыто ", YELLOW)
        };
        right.push(Span::styled(
            txt,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ));
        f.render_widget(
            Paragraph::new(Line::from(right)).alignment(Alignment::Right),
            parts[1],
        );
    }

    fn draw_home(&self, f: &mut Frame, area: Rect) {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(area);

        self.draw_menu(f, body[0]);

        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(10), Constraint::Min(5)])
            .split(body[1]);

        self.draw_info(f, right[0]);
        self.draw_result(f, right[1]);
    }

    fn draw_menu(&self, f: &mut Frame, area: Rect) {
        let items: Vec<ListItem> = self
            .rows
            .iter()
            .map(|r| match r.group {
                Some(g) => ListItem::new(Line::from(vec![
                    Span::styled(" ─ ", Style::default().fg(DIM)),
                    Span::styled(
                        format!("{g} "),
                        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                    ),
                ])),
                None => ListItem::new(Line::from(Span::styled(
                    format!(" {}", r.title),
                    Style::default(),
                ))),
            })
            .collect();

        let mut state = ListState::default();
        state.select(Some(self.selected));

        let title = Line::from(vec![
            Span::styled(" ▍", Style::default().fg(PINK)),
            Span::styled("РАЗДЕЛЫ ", Style::default().fg(DIM)),
        ]);
        let list = List::new(items)
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(DIM)),
            )
            .highlight_style(
                Style::default()
                    .bg(SEL_BG)
                    .fg(SEL_FG)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▸ ");
        f.render_stateful_widget(list, area, &mut state);
    }

    fn draw_info(&self, f: &mut Frame, area: Rect) {
        let row = self.rows.get(self.selected);
        let title = row.map(|r| r.title).unwrap_or("");
        let desc = row.map(|r| r.desc).unwrap_or("");
        let hint = row.map(|r| r.hint).unwrap_or("");

        let mut lines = vec![
            Line::from(Span::styled(
                title.to_string(),
                Style::default().fg(PINK).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(desc.to_string(), Style::default().fg(DIM))),
            Line::from(""),
        ];
        if let Some(kind) = row.and_then(|r| r.kind) {
            lines.push(self.params_line(kind));
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            hint.to_string(),
            Style::default().fg(YELLOW),
        )));

        let block = Block::default()
            .title(Line::from(Span::styled(
                " ОПИСАНИЕ ",
                Style::default().fg(CYAN),
            )))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));
        f.render_widget(
            Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
            area,
        );
    }

    fn params_line(&self, kind: Kind) -> Line<'static> {
        let chip = |label: &str, value: String, accent: Color| {
            Span::styled(
                format!(" {label} {value} "),
                Style::default().fg(accent).bg(Color::Rgb(40, 34, 44)),
            )
        };
        let on_off = |on: bool| {
            if on {
                Span::styled(
                    " вкл ",
                    Style::default().fg(GREEN).bg(Color::Rgb(40, 34, 44)),
                )
            } else {
                Span::styled(
                    " выкл ",
                    Style::default().fg(DIM).bg(Color::Rgb(40, 34, 44)),
                )
            }
        };
        match kind {
            Kind::Pw => {
                if self.settings.pw_words > 0 {
                    return Line::from(vec![
                        chip("слов", self.settings.pw_words.to_string(), CYAN),
                        Span::raw(" "),
                        chip("passphrase", "да".into(), GREEN),
                        Span::raw("  "),
                        Span::styled("p — выключить", Style::default().fg(DIM)),
                    ]);
                }
                Line::from(vec![
                    chip("длина", self.settings.pw_len.to_string(), CYAN),
                    Span::raw(" "),
                    Span::styled("символы", Style::default().fg(DIM)),
                    on_off(self.settings.pw_symbols),
                    Span::raw(" "),
                    Span::styled("цифры", Style::default().fg(DIM)),
                    on_off(self.settings.pw_digits),
                    Span::raw(" "),
                    Span::styled("заглавные", Style::default().fg(DIM)),
                    on_off(self.settings.pw_upper),
                ])
            }
            Kind::Wallet => {
                let coin = ["SOL", "BTC", "ETH"][self.settings.coin.min(2)];
                Line::from(vec![
                    chip("монета", coin.into(), PINK),
                    Span::raw(" "),
                    chip("ключей", self.settings.wallet_count.to_string(), CYAN),
                    Span::raw(" "),
                    chip(
                        "мнемоника",
                        if self.settings.wallet_mnemonic {
                            format!("{} слов", self.settings.strength)
                        } else {
                            "нет".into()
                        },
                        if self.settings.wallet_mnemonic {
                            GREEN
                        } else {
                            DIM
                        },
                    ),
                ])
            }
            Kind::Seed => Line::from(vec![chip("байт", self.settings.seed_len.to_string(), CYAN)]),
            Kind::Ssh => Line::from(vec![chip("формат", "ed25519 · OpenSSH".into(), CYAN)]),
            _ => Line::from(""),
        }
    }

    fn draw_result(&self, f: &mut Frame, area: Rect) {
        let inner_h = area.height.saturating_sub(2) as usize;
        let total = self.result.len();
        let end = total.saturating_sub(self.result_scroll);
        let start = end.saturating_sub(inner_h.max(1));
        let slice = &self.result[start..end.min(total)];

        let lines: Vec<Line> = if slice.is_empty() {
            vec![Line::from(Span::styled(
                "  здесь появится результат — выбери действие и нажми enter",
                Style::default().fg(DIM),
            ))]
        } else {
            slice
                .iter()
                .map(|(tone, text)| match tone {
                    Tone::Secret => Line::from(Span::styled(
                        format!("  {text}"),
                        Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                    )),
                    Tone::Head => Line::from(Span::styled(
                        format!("  {text}"),
                        Style::default().fg(PINK).add_modifier(Modifier::BOLD),
                    )),
                    other => {
                        let (mark, color) = match other {
                            Tone::Ok => ("✓", GREEN),
                            Tone::Warn => ("⚠", YELLOW),
                            Tone::Err => ("✗", RED),
                            _ => ("·", Color::Reset),
                        };
                        Line::from(vec![
                            Span::styled(format!(" {mark} "), Style::default().fg(color)),
                            Span::styled(text.clone(), Style::default().fg(color)),
                        ])
                    }
                })
                .collect()
        };

        let title = if self.result_scroll > 0 {
            format!(" РЕЗУЛЬТАТ  ↑ {} ", self.result_scroll)
        } else {
            " РЕЗУЛЬТАТ ".to_string()
        };
        let block = Block::default()
            .title(Line::from(Span::styled(title, Style::default().fg(CYAN))))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));
        f.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn draw_vault(&self, f: &mut Frame, area: Rect) {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(area);

        let visible = self.vault.visible();
        // ширина внутри рамки минус символ выделения
        let avail = body[0].width.saturating_sub(4) as usize;
        let name_w = 22.min(avail.saturating_sub(14).max(8));
        let kind_w = 8.min(avail.saturating_sub(name_w).max(4));
        let note_w = avail.saturating_sub(name_w + kind_w + 1);
        let items: Vec<ListItem> = if visible.is_empty() {
            vec![ListItem::new(Line::from(Span::styled(
                if self.vault.entries.is_empty() {
                    "  пусто — нажми a, чтобы добавить"
                } else {
                    "  ничего не найдено — esc сбросит фильтр"
                },
                Style::default().fg(DIM),
            )))]
        } else {
            visible
                .iter()
                .map(|e| {
                    let mut head = vec![
                        Span::styled(
                            format!("{:<name_w$}", trunc(&e.name, name_w)),
                            Style::default().add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("{:<kind_w$}", trunc(&e.kind, kind_w)),
                            Style::default().fg(CYAN),
                        ),
                    ];
                    let mut lines = Vec::new();
                    head.insert(0, Span::raw(" "));
                    if e.note.is_empty() {
                        lines.push(Line::from(head));
                    } else if e.note.chars().count() <= note_w {
                        head.push(Span::raw(" "));
                        head.push(Span::styled(e.note.clone(), Style::default().fg(DIM)));
                        lines.push(Line::from(head));
                    } else {
                        // не помещается — переносим комментарий на следующие строки
                        lines.push(Line::from(head));
                        for chunk in wrap_text(&e.note, avail.saturating_sub(4).max(8)) {
                            lines.push(Line::from(Span::styled(
                                format!("   {chunk}"),
                                Style::default().fg(DIM),
                            )));
                        }
                    }
                    ListItem::new(lines)
                })
                .collect()
        };
        let mut state = ListState::default();
        if !visible.is_empty() {
            state.select(Some(self.vault.selected.min(visible.len() - 1)));
        }
        let title = if self.vault.filter.is_empty() {
            format!(" ЗАПИСИ · {} ", visible.len())
        } else {
            format!(
                " ЗАПИСИ · {} из {} · фильтр: {} ",
                visible.len(),
                self.vault.entries.len(),
                trunc(&self.vault.filter, 14)
            )
        };
        let list = List::new(items)
            .block(
                Block::default()
                    .title(Line::from(Span::styled(title, Style::default().fg(CYAN))))
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(DIM)),
            )
            .highlight_style(
                Style::default()
                    .bg(SEL_BG)
                    .fg(SEL_FG)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▸ ");
        f.render_stateful_widget(list, body[0], &mut state);

        let mut lines: Vec<Line> = Vec::new();
        if let Some(e) = visible.get(self.vault.selected.min(visible.len().saturating_sub(1))) {
            lines.push(Line::from(Span::styled(
                e.name.clone(),
                Style::default().fg(PINK).add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("тип: ", Style::default().fg(DIM)),
                Span::styled(e.kind.clone(), Style::default().fg(CYAN)),
                Span::styled("    создано: ", Style::default().fg(DIM)),
                Span::styled(e.created.clone(), Style::default()),
            ]));
            if !e.note.is_empty() {
                lines.push(Line::from(vec![
                    Span::styled("комментарий: ", Style::default().fg(DIM)),
                    Span::styled(e.note.clone(), Style::default().fg(YELLOW)),
                ]));
            }
            lines.push(Line::from(""));
            if self.vault.reveal {
                lines.push(Line::from(Span::styled(
                    format!("секрет: {}", e.secret),
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                )));
            } else {
                let masked: String = "•".repeat(e.secret.chars().count().min(28));
                lines.push(Line::from(vec![
                    Span::styled("секрет: ", Style::default().fg(DIM)),
                    Span::styled(masked, Style::default().fg(GREEN)),
                    Span::styled("   r — показать", Style::default().fg(DIM)),
                ]));
            }
            let extra: Vec<&(String, String)> =
                e.fields.iter().filter(|(l, _)| l != "note").collect();
            if !extra.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled("поля:", Style::default().fg(DIM))));
                for (l, v) in extra {
                    lines.push(Line::from(vec![
                        Span::styled(format!("  {l}: "), Style::default().fg(DIM)),
                        Span::styled(v.clone(), Style::default()),
                    ]));
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "enter/r — секрет · c — копировать · d — удалить · a — добавить · / — фильтр · b — бэкап",
                Style::default().fg(DIM),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "  выбери запись слева",
                Style::default().fg(DIM),
            )));
        }

        let block = Block::default()
            .title(Line::from(Span::styled(
                " ЗАПИСЬ ",
                Style::default().fg(CYAN),
            )))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));
        f.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            body[1],
        );
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));
        let inner = block.inner(area);
        f.render_widget(block, area);
        let parts = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(30), Constraint::Length(40)])
            .split(inner);

        let hint = match (&self.popup, self.screen) {
            (Popup::Input(_), _) => "enter — подтвердить   esc — отмена",
            (Popup::Master(_), _) => "enter — разблокировать   esc — отмена",
            (Popup::Confirm(_), _) => "enter/y — да   esc — нет",
            (Popup::None, Screen::Vault) => {
                "↑↓ выбор   r — секрет   c — копировать   a — добавить   d — удалить   / — фильтр   b — бэкап   V — другое хранилище   esc — назад"
            }
            (Popup::None, Screen::Home) => {
                "↑↓ выбор   ←→ параметр   enter — выполнить   ctrl+s — сохранить   V — хранилище   q — выход"
            }
        };
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(" {hint}"),
                Style::default().fg(DIM),
            ))),
            parts[0],
        );
        let color = if self.status.starts_with('✓') {
            GREEN
        } else if self.status.starts_with('⚠') {
            YELLOW
        } else if self.status.starts_with('✗') {
            RED
        } else {
            DIM
        };
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!("{} ", self.status),
                Style::default().fg(color),
            )))
            .alignment(Alignment::Right),
            parts[1],
        );
    }

    fn draw_popup(&self, f: &mut Frame) {
        let (title, body) = match &self.popup {
            Popup::None => return,
            Popup::Input(st) => {
                let value = if st.secret {
                    "•".repeat(st.value.chars().count())
                } else {
                    st.value.clone()
                };
                (" ВВОД ".to_string(), format!("{}\n\n{value}▌", st.label))
            }
            Popup::Master(st) => {
                let mut body = format!(
                    "хранилище [{}]\nвведи мастер-пароль\n\n{}▌",
                    crate::vault::vault_name(),
                    "•".repeat(st.value.chars().count())
                );
                if let Ok(Some(h)) = crate::vault::hint() {
                    body.push_str(&format!("\n\nподсказка: {h}"));
                }
                if std::fs::read(crate::vault::vault_path())
                    .map(|b| crate::vault::recovery_available(&b))
                    .unwrap_or(false)
                {
                    body.push_str("\n\nзабыл пароль: blackbox store recover (мнемоника)");
                }
                (" МАСТЕР-ПАРОЛЬ ".to_string(), body)
            }
            Popup::Confirm(st) => (" ПОДТВЕРЖДЕНИЕ ".to_string(), st.title.clone()),
        };

        let height = if matches!(self.popup, Popup::Master(_)) {
            10
        } else {
            7
        };
        let area = centered(f.area(), 66, height);
        f.render_widget(Clear, area);
        let block = Block::default()
            .title(Line::from(Span::styled(
                title,
                Style::default().fg(PINK).add_modifier(Modifier::BOLD),
            )))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(PINK));
        f.render_widget(
            Paragraph::new(body).block(block).wrap(Wrap { trim: false }),
            area,
        );
    }
}

// ─────────────────────── помощники ───────────────────────

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Ошибка именно про пароль/расшифровку — только тогда сбрасываем сессию.
fn is_auth_error(s: &str) -> bool {
    let l = s.to_lowercase();
    l.contains("неверный пароль") || l.contains("неверный мастер-пароль")
}

/// Перенос длинного текста по словам (для списков, где нет Paragraph::wrap).
fn wrap_text(s: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![s.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        if cur.is_empty() {
            cur = word.to_string();
        } else if cur.chars().count() + 1 + word.chars().count() <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            out.push(std::mem::take(&mut cur));
            cur = word.to_string();
        }
        while cur.chars().count() > width {
            let head: String = cur.chars().take(width).collect();
            out.push(head);
            cur = cur.chars().skip(width).collect();
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn parse_entries(v: &serde_json::Value) -> Vec<VEntry> {
    let Some(arr) = v.get("entries").and_then(|e| e.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .map(|e| {
            let s = |k: &str| {
                e.get(k)
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let fields: Vec<(String, String)> = e
                .get("fields")
                .and_then(|f| f.as_array())
                .map(|fs| {
                    fs.iter()
                        .filter_map(|f| {
                            let a = f.as_array()?;
                            Some((
                                a.first()?.as_str()?.to_string(),
                                a.get(1)?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let note = fields
                .iter()
                .find(|(l, _)| l == "note")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            VEntry {
                name: s("name"),
                kind: s("kind"),
                created: s("created"),
                note,
                secret: s("secret"),
                fields,
            }
        })
        .collect()
}

fn copy_text(s: &str) -> Result<()> {
    let candidates: [(&str, &[&str]); 4] = [
        ("pbcopy", &[]),
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("clip", &[]),
    ];
    for (bin, args) in candidates {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(ProcStdio::piped())
            .stdout(ProcStdio::null())
            .stderr(ProcStdio::null());
        if let Ok(mut child) = cmd.spawn() {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(s.as_bytes());
            }
            if let Ok(st) = child.wait() {
                if st.success() {
                    return Ok(());
                }
            }
        }
    }
    anyhow::bail!("не найден буфер обмена (pbcopy/wl-copy/xclip/clip)")
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(2)).max(20);
    let h = h.min(area.height.saturating_sub(2)).max(5);
    let x = area.x + (area.width - w) / 2;
    let y = area.y + (area.height - h) / 2;
    Rect::new(x, y, w, h)
}

pub fn run() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        // без TTY (pipe/CI) — строчное меню
        return crate::menu::run();
    }
    let mut app = App::new();
    app.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_export_json() {
        let v = serde_json::json!({
            "entries": [
                {
                    "name": "gmail",
                    "kind": "password",
                    "created": "2026-10-22 00:19",
                    "secret": "pw",
                    "fields": [["note", "личная почта"], ["addr", "x@y.z"]]
                }
            ]
        });
        let e = parse_entries(&v);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].name, "gmail");
        assert_eq!(e[0].note, "личная почта");
        assert_eq!(e[0].fields.len(), 2);
        assert!(parse_entries(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn auth_error_detection() {
        assert!(is_auth_error(
            "неверный пароль / мнемоника (или файл повреждён)"
        ));
        assert!(!is_auth_error("запись «mail» уже есть"));
        assert!(!is_auth_error(""));
    }

    #[test]
    fn trunc_keeps_short_and_ellipsis_long() {
        assert_eq!(trunc("ab", 4), "ab");
        assert_eq!(trunc("abcdef", 4), "abc…");
    }

    #[test]
    fn wraps_long_text_by_words_and_chars() {
        assert_eq!(
            wrap_text("one two three four", 9),
            vec!["one two", "three", "four"]
        );
        assert_eq!(wrap_text("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        assert_eq!(wrap_text("", 5), vec![""]);
    }
}
