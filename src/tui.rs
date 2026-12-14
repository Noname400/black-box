//! Keyboard-first terminal UI. No invocation of the CLI from the event loop.
mod actions;
mod catalog;
mod tools;
use catalog::Scope;
mod clipboard;
mod forms;
mod generate;
#[cfg(test)]
mod tests;
mod view;

use crate::{
    password,
    vault::{self, ui, Entry},
};
use anyhow::{ensure, Result};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute, terminal,
};
use forms::Form;
use std::{
    io::{self, IsTerminal},
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Page {
    Welcome,
    Home,
    Categories(bool),
    Templates(&'static str),
    Tools,
    Manage,
    Backups,
    Records,
    Fields,
    Password,
    Wallet,
    Seed,
    Result,
    Report,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Job {
    Open,
    Save,
    Hint,
    Change,
    Export,
    Add,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Field {
    Length,
    Upper,
    Digits,
    Symbols,
    Phrase,
    Coin,
    Count,
    Mnemonic,
    Words,
    Bytes,
    Timeout,
    Kind,
}
#[derive(Clone, Debug)]
enum Action {
    Go(Page),
    Browse(Scope),
    Favorite,
    Tool(tools::Tool),
    Switch(String),
    Start(Flow),
    Need(Job),
    Restore(PathBuf),
    Backup,
    Lock,
    Adjust(Field),
    Generate,
    Reveal,
    Copy,
    Edit,
    Delete,
    Search,
    Select(usize),
    Again,
    Back,
    Quit,
    Help,
    Doctor,
}
#[derive(Clone, Debug)]
enum Flow {
    Create(Job),
    Unlock(Job),
    Change,
    Recover,
    Hint,
    Import,
    Restore(PathBuf),
    New(&'static str),
    Transform(tools::Tool),
    Edit,
    Save,
    Ssh,
    Convert,
}

enum Modal {
    Form(Form),
    Confirm(String, Action, bool),
    Words(String, Job, bool),
    Search(String),
    Help,
}
struct Settings {
    pw: password::PwOpts,
    phrase: bool,
    phrase_len: usize,
    coin: usize,
    count: usize,
    mnemonic: bool,
    words: usize,
    bytes: usize,
    minutes: usize,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            pw: password::PwOpts {
                len: 20,
                lower: true,
                upper: true,
                digits: true,
                symbols: true,
            },
            phrase: false,
            phrase_len: 5,
            coin: 0,
            count: 1,
            mnemonic: false,
            words: 12,
            bytes: 32,
            minutes: std::env::var("BLACKBOX_LOCK_MINUTES")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(5usize)
                .clamp(1, 120),
        }
    }
}
struct App {
    page: Page,
    cursor: usize,
    home: usize,
    modal: Option<Modal>,
    status: String,
    master: Option<String>,
    entries: Vec<Entry>,
    query: String,
    scope: Scope,
    add_from: Page,
    kind: usize,
    selected: usize,
    field: usize,
    result: Option<Entry>,
    origin: Page,
    report: String,
    return_to: Page,
    scroll: u16,
    settings: Settings,
    last: Instant,
    revealed: Option<Instant>,
    running: bool,
    vaults: Vec<String>,
    backups: Vec<PathBuf>,
}
impl App {
    fn new() -> Self {
        Self {
            page: Page::Home,
            cursor: 0,
            home: 0,
            modal: None,
            status: String::new(),
            master: None,
            entries: vec![],
            query: String::new(),
            scope: Scope::All,
            add_from: Page::Home,
            kind: 0,
            selected: 0,
            field: 0,
            result: None,
            origin: Page::Password,
            report: String::new(),
            return_to: Page::Home,
            scroll: 0,
            settings: Settings::default(),
            last: Instant::now(),
            revealed: None,
            running: true,
            vaults: vec![],
            backups: vec![],
        }
    }
    fn start(&mut self) {
        self.go(Page::Welcome);
        let preferred = vault::vault_name();
        self.cursor = self
            .vaults
            .iter()
            .position(|n| n == &preferred)
            .unwrap_or(0);
    }
    fn go(&mut self, page: Page) {
        self.page = page;
        self.cursor = if page == Page::Home { self.home } else { 0 };
        self.scroll = 0;
        self.revealed = None;
        self.field = 0;
        if matches!(page, Page::Welcome | Page::Manage | Page::Backups) {
            self.vaults = vault::list_vaults()
                .into_iter()
                .map(|(name, _)| name)
                .filter(|n| vault::valid_name(n))
                .collect();
        }
        if matches!(page, Page::Manage | Page::Backups) {
            self.backups = ui::backups();
        }
        if page != Page::Report {
            self.report.clear();
        }
    }
    fn lock(&mut self) {
        self.master = None;
        self.entries.clear();
        self.query.clear();
        self.scope = Scope::All;
        self.kind = 0;
        self.selected = 0;
        self.result = None;
        self.modal = None;
        self.home = 0;
        self.start();
        self.status = "Заблокировано".into();
    }
    fn tick(&mut self, now: Instant) {
        if self
            .revealed
            .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(15))
        {
            if self.page == Page::Report {
                self.go(self.return_to);
                self.status = "Результат конвертации скрыт".into();
            }
            self.revealed = None;
            self.scroll = 0;
        }
        if now.duration_since(self.last) >= Duration::from_secs(self.settings.minutes as u64 * 60)
            && (self.master.is_some()
                || self.result.is_some()
                || self.modal.is_some()
                || self.page == Page::Report)
        {
            self.lock();
            self.last = now;
        }
    }
    fn key(&mut self, key: KeyEvent) -> Result<()> {
        use KeyCode::*;
        self.status.clear();
        self.last = Instant::now();
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let code = match key.code {
            Char(c) => Char(layout(c)),
            other => other,
        };
        if ctrl && code == Char('l') {
            self.lock();
            return Ok(());
        }
        if ctrl && self.modal.is_some() {
            return Ok(());
        }
        if let Some(m) = self.modal.take() {
            return self.modal_key(m, key.code, code);
        }
        // The picker owns input until authentication. Never dispatch home shortcuts here.
        if self.page == Page::Welcome {
            let count = self.vaults.len() + 1;
            match code {
                Esc | Char('q') => self.running = false,
                Char('c') if ctrl => self.running = false,
                Up | Char('k') => self.cursor = step(self.cursor, count, false),
                Down | Char('j') => self.cursor = step(self.cursor, count, true),
                Enter => self.act(self.items()[self.cursor].1.clone())?,
                F(2) if self.cursor < self.vaults.len() => {
                    std::env::set_var("BLACKBOX_VAULT", &self.vaults[self.cursor]);
                    self.form(Flow::Recover);
                }
                _ => {}
            }
            return Ok(());
        }
        let items = self.items();
        let action = match code {
            Char('c') if ctrl => Action::Quit,
            Char('s') if ctrl && self.page == Page::Result => Action::Need(Job::Save),
            _ if ctrl => return Ok(()),
            Char('q') => Action::Quit,
            Esc => Action::Back,
            Char('?') => Action::Help,
            Char('V') if self.result.is_none() => Action::Go(Page::Manage),
            PageUp | PageDown => {
                self.scroll = if code == PageUp {
                    self.scroll.saturating_sub(5)
                } else {
                    self.scroll.saturating_add(5)
                };
                return Ok(());
            }
            Up | Down | Char('j' | 'k') if self.page == Page::Report => return Ok(()),
            Up | Down | Char('j' | 'k') => {
                let down = matches!(code, Down | Char('j'));
                self.cursor = step(self.cursor, items.len(), down);
                self.scroll = 0;
                self.revealed = None;
                if self.page == Page::Home {
                    self.home = self.cursor;
                }
                if self.page == Page::Records {
                    self.sync_selection();
                }
                return Ok(());
            }
            Left | Right if self.page == Page::Records => Action::Adjust(Field::Kind),
            Left | Right | Tab | BackTab if matches!(self.page, Page::Fields | Page::Result) => {
                if let Some(e) = self.current() {
                    self.field = step(self.field, e.fields.len() + 1, matches!(code, Right | Tab));
                    self.revealed = None;
                    self.scroll = 0;
                }
                return Ok(());
            }
            Left | Right if matches!(items.get(self.cursor), Some((_, Action::Adjust(_)))) => {
                if let Action::Adjust(field) = items[self.cursor].1 {
                    self.adjust(field, code == Right);
                }
                return Ok(());
            }
            Tab if self.page == Page::Records && self.current().is_some() => {
                Action::Go(Page::Fields)
            }
            Backspace if self.page == Page::Fields => Action::Back,
            Enter | Char(' ') => items
                .get(self.cursor)
                .map(|i| i.1.clone())
                .unwrap_or(Action::Back),
            Char('a') if matches!(self.page, Page::Home | Page::Records) => Action::Need(Job::Add),
            Char('/') if matches!(self.page, Page::Home | Page::Records) => Action::Search,
            Char('f') if self.page == Page::Home => Action::Browse(Scope::Favorites),
            Char('f') if matches!(self.page, Page::Records | Page::Fields) => Action::Favorite,
            Char('b') if self.page == Page::Records => Action::Backup,
            Char('e') if matches!(self.page, Page::Records | Page::Fields) => Action::Edit,
            Delete if matches!(self.page, Page::Records | Page::Fields) => Action::Delete,
            Char('r') if self.current().is_some() => Action::Reveal,
            Char('c') if self.current().is_some() => Action::Copy,
            _ => return Ok(()),
        };
        if matches!(action, Action::Adjust(Field::Kind)) {
            self.adjust(Field::Kind, code != Left);
            return Ok(());
        }
        self.act(action)
    }
}
fn step(i: usize, n: usize, next: bool) -> usize {
    if n == 0 {
        0
    } else if next {
        (i + 1) % n
    } else {
        (i + n - 1) % n
    }
}
fn layout(c: char) -> char {
    let ru = "йцукенгшщзхъфывапролджэячсмитьбю.ЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ,";
    let en = "qwertyuiop[]asdfghjkl;'zxcvbnm,./QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>?";
    ru.chars()
        .zip(en.chars())
        .find(|(r, _)| *r == c)
        .map_or(c, |(_, e)| e)
}
struct RestoreTerminal;
impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            event::DisableBracketedPaste,
            terminal::LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
}
pub fn run() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return crate::menu::run();
    }
    vault::ensure_layout()?;
    terminal::enable_raw_mode()?;
    let _restore = RestoreTerminal;
    execute!(
        io::stdout(),
        terminal::EnterAlternateScreen,
        event::EnableBracketedPaste
    )?;
    let mut term = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(io::stdout()))?;
    let mut app = App::new();
    app.start();
    while app.running {
        app.tick(Instant::now());
        let size = term.draw(|f| app.draw(f))?.area;
        if event::poll(Duration::from_millis(300))? {
            app.tick(Instant::now());
            let ev = event::read()?;
            if size.width < 48
                || size.height < 15
                || (matches!(app.modal, Some(Modal::Words(..)))
                    && (size.width < 52 || size.height < 19))
            {
                if let Event::Key(k) = ev {
                    if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('l') {
                        app.lock();
                    } else if k.code == KeyCode::Char('q')
                        && app.modal.is_none()
                        && app.result.is_none()
                    {
                        app.running = false;
                    }
                }
                continue;
            }
            match ev {
                Event::Key(k) if k.kind == KeyEventKind::Press => {
                    if let Err(e) = app.key(k) {
                        app.status = format!("Ошибка: {e}");
                    }
                }
                Event::Paste(s) => app.paste(&s),
                _ => {}
            }
        }
    }
    Ok(())
}
