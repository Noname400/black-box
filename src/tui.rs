//! TUI black-box: «крутая консоль» на ratatui.
//!
//! Экран: шапка с брендом и статусом хранилища, меню разделов слева,
//! карточка действия с параметрами и живой журнал справа, подсказки снизу.
//! Действия выполняются через собственный CLI (дочерний процесс), поэтому
//! весь проверенный код переиспользуется без дублирования.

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
use std::io::{self, IsTerminal};
use std::process::{Command, Stdio as ProcStdio};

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
    StoreInit,
    StoreLs,
    StoreGet,
    StoreAdd,
    StoreRm,
    StoreSearch,
    StoreExport,
    StorePasswd,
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
            "Пароль / passphrase",
            "Криптостойкий пароль для сайтов, почты и сервисов. Passphrase — слова из списка BIP39.",
            "←→ длина (или число слов) · w passphrase · enter сгенерировать"
        ),
        item!(
            Kind::Wallet,
            "Кошелёк SOL / BTC / ETH",
            "Крипто-ключи по стандартам BIP32/BIP44 и SLIP-10. Можно вывести из новой BIP39-мнемоники.",
            "←→ число ключей · c монета · m мнемоника · s слов · enter"
        ),
        item!(
            Kind::Ssh,
            "SSH-ключ для сервера",
            "ed25519 в формате OpenSSH: приватный файл 0600, .pub для authorized_keys, отпечаток SHA256.",
            "enter — спросит имя, запишет в ~/.ssh/blackbox_<имя>"
        ),
        item!(
            Kind::Seed,
            "Случайный seed",
            "Сырые случайные байты в разных представлениях — для seed, ключей и заметок.",
            "←→ длина в байтах · enter сгенерировать"
        ),
        group!("КОНВЕРТЕР"),
        item!(
            Kind::Convert,
            "Приватник → все форматы",
            "Принимает hex, base58, base64, JSON-массив, WIF или мнемонику; показывает ключ во всех форматах.",
            "enter — ввести ключ (скрыто)"
        ),
        group!("ХРАНИЛИЩЕ"),
        item!(
            Kind::StoreInit,
            "Создать хранилище",
            "Инициализирует ~/.blackbox новым мастер-паролем (Argon2id + XChaCha20-Poly1305).",
            "enter — придумать мастер-пароль"
        ),
        item!(
            Kind::StoreLs,
            "Список записей",
            "Все записи хранилища с типами и датами. Секреты не показываются.",
            "enter — показать список"
        ),
        item!(
            Kind::StoreGet,
            "Показать запись",
            "Показывает запись. Секрет маскируется, пока не включён режим reveal.",
            "←→ переключить reveal (r) · enter — имя записи"
        ),
        item!(
            Kind::StoreAdd,
            "Добавить запись",
            "Имя, затем секрет скрытым вводом. Пустой секрет — сгенерировать пароль 20 символов.",
            "enter — имя, затем секрет"
        ),
        item!(
            Kind::StoreRm,
            "Удалить запись",
            "Удаляет запись по имени. Перед удалением спросит подтверждение.",
            "enter — имя записи"
        ),
        item!(
            Kind::StoreSearch,
            "Поиск",
            "Поиск по имени, типу и заметке.",
            "enter — запрос"
        ),
        item!(
            Kind::StoreExport,
            "Экспорт JSON",
            "Выгружает хранилище в JSON. С включённым reveal — вместе с секретами.",
            "←→ reveal (r) · enter экспорт"
        ),
        item!(
            Kind::StorePasswd,
            "Сменить мастер-пароль",
            "Меняет мастер-пароль хранилища. Ввод происходит в обычном терминале — TUI временно свернётся.",
            "enter — свернуть TUI и сменить пароль"
        ),
        group!("СИСТЕМА"),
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
    pw_words: usize, // 0 = обычный пароль
    coin: usize,     // 0 sol, 1 btc, 2 eth
    wallet_count: usize,
    wallet_mnemonic: bool,
    strength: usize, // 12 | 15 | 18 | 21 | 24
    seed_len: usize,
    reveal: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            pw_len: 20,
            pw_words: 0,
            coin: 0,
            wallet_count: 1,
            wallet_mnemonic: false,
            strength: 12,
            seed_len: 32,
            reveal: false,
        }
    }
}

#[derive(Clone, Copy)]
enum LogKind {
    Info,
    Ok,
    Warn,
    Err,
}

struct InputState {
    kind: Kind,
    label: &'static str,
    value: String,
    secret: bool,
    stage: u8,
    name: String,
}

struct MasterState {
    value: String,
    pending: Option<(Kind, Vec<String>)>,
}

struct ConfirmState {
    title: String,
    kind: Kind,
    name: String,
}

enum Popup {
    None,
    Input(InputState),
    Master(MasterState),
    Confirm(ConfirmState),
}

pub struct App {
    rows: Vec<Row>,
    selected: usize,
    popup: Popup,
    log: Vec<(LogKind, String)>,
    log_scroll: usize,
    settings: Settings,
    master: Option<String>,
    running: bool,
}

impl App {
    fn new() -> Self {
        let rows = rows();
        let selected = rows.iter().position(|r| r.kind.is_some()).unwrap_or(0);
        Self {
            rows,
            selected,
            popup: Popup::None,
            log: vec![(
                LogKind::Info,
                "готов к работе — выбери действие стрелками и нажми enter".into(),
            )],
            log_scroll: 0,
            settings: Settings::default(),
            master: None,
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

    // ─────────────────────── ввод ───────────────────────

    fn on_key(&mut self, term: &mut Term, key: KeyEvent) -> Result<()> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.running = false;
            return Ok(());
        }
        let popup = std::mem::replace(&mut self.popup, Popup::None);
        match popup {
            Popup::None => self.on_key_main(term, key)?,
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
                        self.push(LogKind::Warn, "мастер-пароль короче 8 символов");
                        st.value.clear();
                        self.popup = Popup::Master(st);
                    } else {
                        self.master = Some(std::mem::take(&mut st.value));
                        if let Some((kind, args)) = st.pending {
                            self.execute_args(kind, args);
                        } else {
                            self.push(LogKind::Ok, "хранилище разблокировано в этой сессии");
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
                KeyCode::Esc => {}
                KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('д') => {
                    self.execute_args(
                        st.kind,
                        vec!["store".into(), "rm".into(), st.name, "--yes".into()],
                    );
                }
                _ => {}
            },
        }
        Ok(())
    }

    fn on_key_main(&mut self, term: &mut Term, key: KeyEvent) -> Result<()> {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.running = false,
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Left | KeyCode::Char('h') => self.adjust(-1),
            KeyCode::Right | KeyCode::Char('l') => self.adjust(1),
            KeyCode::PageUp => {
                self.log_scroll = (self.log_scroll + 5).min(self.log.len().saturating_sub(1));
            }
            KeyCode::PageDown => self.log_scroll = self.log_scroll.saturating_sub(5),
            KeyCode::Char('w') => {
                self.settings.pw_words = if self.settings.pw_words > 0 { 0 } else { 5 }
            }
            KeyCode::Char('c') => self.settings.coin = (self.settings.coin + 1) % 3,
            KeyCode::Char('m') => self.settings.wallet_mnemonic = !self.settings.wallet_mnemonic,
            KeyCode::Char('s') => {
                let opts = [12usize, 15, 18, 21, 24];
                let idx = opts
                    .iter()
                    .position(|&x| x == self.settings.strength)
                    .unwrap_or(0);
                self.settings.strength = opts[(idx + 1) % opts.len()];
            }
            KeyCode::Char('r') => self.settings.reveal = !self.settings.reveal,
            KeyCode::Enter => self.activate(term)?,
            _ => {}
        }
        Ok(())
    }

    fn move_sel(&mut self, dir: i32) {
        let mut i = self.selected as i32 + dir;
        while i >= 0 && i < self.rows.len() as i32 {
            if self.rows[i as usize].kind.is_some() {
                self.selected = i as usize;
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
            Kind::StoreGet | Kind::StoreExport => {
                self.settings.reveal = !self.settings.reveal;
            }
            _ => {}
        }
    }

    // ─────────────────────── действия ───────────────────────

    fn activate(&mut self, term: &mut Term) -> Result<()> {
        let Some(kind) = self.current_kind() else {
            return Ok(());
        };
        match kind {
            Kind::Pw => {
                let mut args = vec!["pw".to_string(), "gen".to_string()];
                if self.settings.pw_words > 0 {
                    args.push("--words".into());
                    args.push(self.settings.pw_words.to_string());
                } else {
                    args.push(self.settings.pw_len.to_string());
                }
                self.execute_args(Kind::Pw, args);
            }
            Kind::Wallet => {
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
                self.execute_args(Kind::Wallet, args);
            }
            Kind::Ssh => {
                self.popup = Popup::Input(InputState {
                    kind,
                    label: "имя/назначение сервера (enter = vps)",
                    value: String::new(),
                    secret: false,
                    stage: 0,
                    name: String::new(),
                });
            }
            Kind::Seed => {
                let args = vec![
                    "gen".to_string(),
                    "key".to_string(),
                    "--len".to_string(),
                    self.settings.seed_len.to_string(),
                ];
                self.execute_args(Kind::Seed, args);
            }
            Kind::Convert => {
                self.popup = Popup::Input(InputState {
                    kind,
                    label: "приватник / мнемоника (скрытый ввод)",
                    value: String::new(),
                    secret: true,
                    stage: 0,
                    name: String::new(),
                });
            }
            Kind::StoreInit => {
                self.popup = Popup::Input(InputState {
                    kind,
                    label: "новый мастер-пароль (мин. 8 символов)",
                    value: String::new(),
                    secret: true,
                    stage: 0,
                    name: String::new(),
                });
            }
            Kind::StoreLs | Kind::StoreExport | Kind::Doctor => {
                let mut args: Vec<String> = match kind {
                    Kind::StoreLs => vec!["store".into(), "ls".into()],
                    Kind::StoreExport => vec!["store".into(), "export".into()],
                    _ => vec!["doctor".into()],
                };
                if kind == Kind::StoreExport && self.settings.reveal {
                    args.push("--with-secrets".into());
                }
                self.execute_args(kind, args);
            }
            Kind::StoreGet | Kind::StoreAdd | Kind::StoreRm | Kind::StoreSearch => {
                let label = match kind {
                    Kind::StoreGet => "имя записи",
                    Kind::StoreAdd => "имя новой записи",
                    Kind::StoreRm => "какую запись удалить",
                    _ => "поисковый запрос",
                };
                self.popup = Popup::Input(InputState {
                    kind,
                    label,
                    value: String::new(),
                    secret: false,
                    stage: 0,
                    name: String::new(),
                });
            }
            Kind::StorePasswd => {
                self.run_interactive(term, vec!["store".into(), "passwd".into()]);
            }
        }
        Ok(())
    }

    fn submit_input(&mut self, st: InputState) -> Result<()> {
        match st.kind {
            Kind::Ssh => {
                let name = if st.value.trim().is_empty() {
                    "vps".to_string()
                } else {
                    st.value.trim().to_string()
                };
                let out = format!("~/.ssh/blackbox_{name}");
                self.execute_args(
                    Kind::Ssh,
                    vec![
                        "gen".into(),
                        "ssh".into(),
                        "--name".into(),
                        name,
                        "--out".into(),
                        out,
                    ],
                );
            }
            Kind::Convert => {
                let key = st.value.trim().to_string();
                if key.is_empty() {
                    self.push(LogKind::Warn, "ключ пустой — отменено");
                } else {
                    self.execute_args(Kind::Convert, vec!["key".into(), key]);
                }
            }
            Kind::StoreInit => {
                if st.value.len() < 8 {
                    self.push(LogKind::Warn, "мастер-пароль короче 8 символов");
                    self.popup = Popup::Input(InputState {
                        value: String::new(),
                        ..st
                    });
                } else {
                    self.master = Some(st.value);
                    self.execute_args(Kind::StoreInit, vec!["store".into(), "init".into()]);
                }
            }
            Kind::StoreAdd if st.stage == 0 => {
                let name = st.value.trim().to_string();
                if name.is_empty() {
                    self.push(LogKind::Warn, "имя не может быть пустым");
                    self.popup = Popup::Input(InputState {
                        value: String::new(),
                        ..st
                    });
                } else {
                    self.popup = Popup::Input(InputState {
                        kind: Kind::StoreAdd,
                        label: "секрет (пусто = сгенерировать 20 символов)",
                        value: String::new(),
                        secret: true,
                        stage: 1,
                        name,
                    });
                }
            }
            Kind::StoreAdd => {
                let name = st.name;
                let args = if st.value.is_empty() {
                    vec![
                        "store".into(),
                        "add".into(),
                        name,
                        "--generate".into(),
                        "--len".into(),
                        "20".into(),
                    ]
                } else {
                    vec![
                        "store".into(),
                        "add".into(),
                        name,
                        "--secret".into(),
                        st.value,
                    ]
                };
                self.execute_args(Kind::StoreAdd, args);
            }
            Kind::StoreGet => {
                let name = st.value.trim().to_string();
                if name.is_empty() {
                    self.push(LogKind::Warn, "имя записи пустое");
                } else {
                    let mut args = vec!["store".into(), "get".into(), name];
                    if self.settings.reveal {
                        args.push("--reveal".into());
                    }
                    self.execute_args(Kind::StoreGet, args);
                }
            }
            Kind::StoreRm => {
                let name = st.value.trim().to_string();
                if name.is_empty() {
                    self.push(LogKind::Warn, "имя записи пустое");
                } else {
                    self.popup = Popup::Confirm(ConfirmState {
                        title: format!("удалить запись «{name}»? (enter/y — да, esc — нет)"),
                        kind: Kind::StoreRm,
                        name,
                    });
                }
            }
            Kind::StoreSearch => {
                let q = st.value.trim().to_string();
                if q.is_empty() {
                    self.push(LogKind::Warn, "пустой запрос");
                } else {
                    self.execute_args(Kind::StoreSearch, vec!["store".into(), "search".into(), q]);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn needs_master(kind: Kind) -> bool {
        matches!(
            kind,
            Kind::StoreLs
                | Kind::StoreGet
                | Kind::StoreAdd
                | Kind::StoreRm
                | Kind::StoreSearch
                | Kind::StoreExport
        )
    }

    fn execute_args(&mut self, kind: Kind, args: Vec<String>) {
        if Self::needs_master(kind) && self.master.is_none() {
            self.popup = Popup::Master(MasterState {
                value: String::new(),
                pending: Some((kind, args)),
            });
            return;
        }
        self.run_capture(args);
    }

    fn run_capture(&mut self, args: Vec<String>) {
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(e) => {
                self.push(LogKind::Err, format!("не удалось найти бинарь: {e}"));
                return;
            }
        };
        self.push(LogKind::Info, format!("$ blackbox {}", args.join(" ")));
        let mut cmd = Command::new(exe);
        cmd.args(&args)
            .stdin(ProcStdio::null())
            .stdout(ProcStdio::piped())
            .stderr(ProcStdio::piped());
        if let Some(m) = &self.master {
            cmd.env("BLACKBOX_MASTER", m);
        }
        match cmd.output() {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                for line in stdout.lines().chain(stderr.lines()) {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let kind = if line.contains('✓') {
                        LogKind::Ok
                    } else if line.contains('⚠') || line.to_lowercase().contains("warning") {
                        LogKind::Warn
                    } else if line.contains('✗') || line.starts_with("error") {
                        LogKind::Err
                    } else {
                        LogKind::Info
                    };
                    self.push(kind, line.trim_end().to_string());
                }
                if !out.status.success() {
                    self.master = None; // возможно, неверный пароль — попросим снова
                    self.push(
                        LogKind::Err,
                        format!(
                            "команда завершилась с кодом {}",
                            out.status.code().unwrap_or(-1)
                        ),
                    );
                }
            }
            Err(e) => self.push(LogKind::Err, format!("запуск не удался: {e}")),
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
        match status {
            Ok(s) if s.success() => self.push(LogKind::Ok, "готово"),
            Ok(s) => self.push(
                LogKind::Err,
                format!("команда завершилась с кодом {}", s.code().unwrap_or(-1)),
            ),
            Err(e) => self.push(LogKind::Err, format!("запуск не удался: {e}")),
        }
        let _ = term.draw(|f| self.ui(f));
    }

    fn push(&mut self, kind: LogKind, text: impl Into<String>) {
        self.log.push((kind, text.into()));
        if self.log.len() > 400 {
            self.log.drain(0..100);
        }
        self.log_scroll = 0;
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

        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(chunks[1]);

        self.draw_menu(f, body[0]);

        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(9), Constraint::Min(5)])
            .split(body[1]);

        self.draw_info(f, right[0]);
        self.draw_log(f, right[1]);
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
            .constraints([Constraint::Min(20), Constraint::Length(26)])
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
            Span::styled("  ·  локальный менеджер секретов", Style::default().fg(DIM)),
        ]);
        f.render_widget(Paragraph::new(logo), parts[0]);

        let (txt, color) = if self.master.is_some() {
            ("🔓 сессия открыта ", GREEN)
        } else {
            ("🔒 хранилище закрыто ", YELLOW)
        };
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                txt,
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )))
            .alignment(Alignment::Right),
            parts[1],
        );
    }

    fn draw_menu(&mut self, f: &mut Frame, area: Rect) {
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
            Line::from(""),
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
        match kind {
            Kind::Pw => {
                if self.settings.pw_words > 0 {
                    Line::from(vec![
                        chip("слова", self.settings.pw_words.to_string(), CYAN),
                        Span::raw("  "),
                        chip("passphrase", "вкл".into(), GREEN),
                    ])
                } else {
                    Line::from(vec![
                        chip("длина", self.settings.pw_len.to_string(), CYAN),
                        Span::raw("  "),
                        chip("passphrase", "выкл".into(), DIM),
                    ])
                }
            }
            Kind::Wallet => {
                let coin = ["SOL", "BTC", "ETH"][self.settings.coin.min(2)];
                Line::from(vec![
                    chip("монета", coin.into(), PINK),
                    Span::raw("  "),
                    chip("ключей", self.settings.wallet_count.to_string(), CYAN),
                    Span::raw("  "),
                    chip(
                        "мнемоника",
                        if self.settings.wallet_mnemonic {
                            format!("да · {} слов", self.settings.strength)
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
            Kind::StoreGet | Kind::StoreExport => Line::from(vec![chip(
                "reveal",
                if self.settings.reveal {
                    "вкл".into()
                } else {
                    "выкл".into()
                },
                if self.settings.reveal { RED } else { GREEN },
            )]),
            Kind::Ssh => Line::from(vec![chip("формат", "ed25519 · OpenSSH".into(), CYAN)]),
            _ => Line::from(""),
        }
    }

    fn draw_log(&self, f: &mut Frame, area: Rect) {
        let inner_h = area.height.saturating_sub(2) as usize;
        let total = self.log.len();
        let end = total.saturating_sub(self.log_scroll);
        let start = end.saturating_sub(inner_h.max(1));
        let slice = &self.log[start..end.min(total)];

        let lines: Vec<Line> = slice
            .iter()
            .map(|(kind, text)| {
                let (mark, color) = match kind {
                    LogKind::Info => ("·", Color::Reset),
                    LogKind::Ok => ("✓", GREEN),
                    LogKind::Warn => ("⚠", YELLOW),
                    LogKind::Err => ("✗", RED),
                };
                Line::from(vec![
                    Span::styled(format!(" {mark} "), Style::default().fg(color)),
                    Span::styled(text.clone(), Style::default().fg(color)),
                ])
            })
            .collect();

        let title = if self.log_scroll > 0 {
            format!(" ЖУРНАЛ  ↑ прокручено на {} ", self.log_scroll)
        } else {
            " ЖУРНАЛ ".to_string()
        };
        let block = Block::default()
            .title(Line::from(Span::styled(title, Style::default().fg(CYAN))))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));
        f.render_widget(Paragraph::new(lines).block(block), area);
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let hint = match self.popup {
            Popup::None => "↑↓ выбор   ←→ параметр   enter запуск   pgup/pgdn журнал   q выход",
            Popup::Input(_) => "enter — подтвердить   esc — отмена",
            Popup::Master(_) => "enter — разблокировать   esc — отмена",
            Popup::Confirm(_) => "enter/y — да   esc — нет",
        };
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(" {hint}"),
                Style::default().fg(DIM),
            ))),
            inner,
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
            Popup::Master(st) => (
                " МАСТЕР-ПАРОЛЬ ".to_string(),
                format!(
                    "введи мастер-пароль хранилища\n\n{}▌",
                    "•".repeat(st.value.chars().count())
                ),
            ),
            Popup::Confirm(st) => (" ПОДТВЕРЖДЕНИЕ ".to_string(), st.title.clone()),
        };

        let area = centered(f.area(), 62, 7);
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
