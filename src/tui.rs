//! TUI-интерфейс: псевдографика, рамки, подсветка — «крутая консоль».
//! Запуск `blackbox` без параметров открывает полноценное окно.

use crate::{
    cmd_gen, cmd_pw, convert, password, vault, wallet, GenAction, GenOpts, PwAction, SshOpts,
};
use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute, terminal,
};
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph},
    Frame,
};
use std::io;

#[derive(Clone)]
struct MenuItem {
    label: &'static str,
    desc: &'static str,
}

pub struct TuiApp {
    items: Vec<MenuItem>,
    selected: usize,
    log: Vec<String>,
    input_mode: Option<InputMode>,
    running: bool,
}

enum InputMode {
    Text(String),
    Password(String),
}

impl TuiApp {
    fn new() -> Self {
        Self {
            items: vec![
                MenuItem {
                    label: "Пароль / passphrase",
                    desc: "генерация криптостойких паролей",
                },
                MenuItem {
                    label: "Кошелёк sol/btc/eth",
                    desc: "крипто-ключи (можно из мнемоники)",
                },
                MenuItem {
                    label: "SSH-ключ для сервера",
                    desc: "ed25519 + authorized_keys + vault",
                },
                MenuItem {
                    label: "Случайный seed",
                    desc: "секрет/seed в разных форматах",
                },
                MenuItem {
                    label: "Конвертер приватника",
                    desc: "base58/hex/bytes/base64/WIF/адрес",
                },
                MenuItem {
                    label: "Хранилище: список",
                    desc: "store ls",
                },
                MenuItem {
                    label: "Хранилище: показать",
                    desc: "store get (секрет скрыт без --reveal)",
                },
                MenuItem {
                    label: "Хранилище: добавить",
                    desc: "store add (скрытый ввод секрета)",
                },
                MenuItem {
                    label: "Хранилище: удалить",
                    desc: "store rm с подтверждением",
                },
                MenuItem {
                    label: "Поиск",
                    desc: "store search",
                },
                MenuItem {
                    label: "Экспорт JSON",
                    desc: "store export (с предупреждением)",
                },
                MenuItem {
                    label: "Мастер-пароль",
                    desc: "store passwd",
                },
                MenuItem {
                    label: "Доктор",
                    desc: "диагностика окружения",
                },
            ],
            selected: 0,
            log: vec![
                "🖤 black-box TUI".into(),
                "используй ↑/↓ или j/k для навигации, Enter для выбора, q для выхода".into(),
            ],
            input_mode: None,
            running: true,
        }
    }

    fn run(&mut self) -> Result<()> {
        terminal::enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, terminal::EnterAlternateScreen)?;
        let backend = ratatui::backend::CrosstermBackend::new(stdout);
        let mut terminal = ratatui::Terminal::new(backend)?;

        let res = self.event_loop(&mut terminal);

        terminal::disable_raw_mode()?;
        execute!(terminal.backend_mut(), terminal::LeaveAlternateScreen)?;
        terminal.show_cursor()?;
        res
    }

    fn event_loop(
        &mut self,
        term: &mut ratatui::Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>,
    ) -> Result<()> {
        while self.running {
            term.draw(|f| self.ui(f))?;
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    self.handle_key(key.code)?;
                }
            }
        }
        Ok(())
    }

    fn handle_key(&mut self, code: KeyCode) -> Result<()> {
        match &mut self.input_mode {
            Some(InputMode::Text(ref mut s)) | Some(InputMode::Password(ref mut s)) => match code {
                KeyCode::Esc => {
                    self.input_mode = None;
                }
                KeyCode::Enter => {
                    let val = std::mem::take(s);
                    self.input_mode = None;
                    self.run_action(val)?;
                }
                KeyCode::Backspace => {
                    s.pop();
                }
                KeyCode::Char(c) => s.push(c),
                _ => {}
            },
            None => {
                match code {
                    KeyCode::Char('q') | KeyCode::Esc => self.running = false,
                    KeyCode::Down | KeyCode::Char('j') => {
                        if self.selected + 1 < self.items.len() {
                            self.selected += 1;
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        if self.selected > 0 {
                            self.selected -= 1;
                        }
                    }
                    KeyCode::Enter => {
                        let item = &self.items[self.selected];
                        // некоторые действия требуют ввода имени/значения
                        match item.label {
                            "Хранилище: показать"
                            | "Хранилище: удалить"
                            | "Поиск"
                            | "Конвертер приватника" => {
                                self.input_mode = Some(InputMode::Text(String::new()));
                            }
                            "Хранилище: добавить" => {
                                self.input_mode = Some(InputMode::Text(String::new()));
                                // имя записи
                            }
                            _ => self.run_action(String::new())?,
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn run_action(&mut self, input: String) -> Result<()> {
        let label = self.items[self.selected].label;
        match label {
            "Пароль / passphrase" => {
                // простой вариант: длина 20, все классы символов
                cmd_pw(PwAction::Gen {
                    len: 20,
                    n: 1,
                    no_symbols: false,
                    no_digits: false,
                    no_upper: false,
                    words: None,
                    sep: "-".into(),
                    copy: true,
                    save: None,
                })?;
            }
            "Кошелёк sol/btc/eth" => {
                cmd_gen(GenAction::Sol(GenOpts {
                    n: 1,
                    mnemonic: false,
                    strength: 12,
                    path: None,
                    save: Some("wallet-tui".into()),
                    only_mnemonic: false,
                }))?;
            }
            "SSH-ключ для сервера" => {
                cmd_gen(GenAction::Ssh(SshOpts {
                    n: 1,
                    name: "tui-vps".into(),
                    out: Some("~/.ssh/blackbox_tui_vps".into()),
                    save: Some("tui-vps".into()),
                    copy: true,
                }))?;
            }
            "Случайный seed" => {
                wallet::generate_raw_key(32, Some("seed-tui".into()))?;
            }
            "Конвертер приватника" => {
                if !input.is_empty() {
                    let w = convert::inspect(&input, "auto")?;
                    convert::print_wallet(&w, "all");
                } else {
                    self.log.push("⚠ введите приватник".into());
                }
            }
            "Хранилище: список" => vault::list()?,
            "Хранилище: показать" => {
                if !input.is_empty() {
                    vault::get(&input, false, true)?;
                } else {
                    self.log.push("⚠ введите имя".into());
                }
            }
            "Хранилище: добавить" => {
                if !input.is_empty() {
                    // пока просто генерируем пароль и сохраняем
                    let secret = password::generate(&password::PwOpts {
                        len: 20,
                        lower: true,
                        upper: true,
                        digits: true,
                        symbols: true,
                    })?;
                    vault::add_entry(&input, "password", &secret, &[])?;
                } else {
                    self.log.push("⚠ введите имя".into());
                }
            }
            "Хранилище: удалить" => {
                if !input.is_empty() {
                    vault::remove(&input, false)?;
                } else {
                    self.log.push("⚠ введите имя".into());
                }
            }
            "Поиск" => {
                if !input.is_empty() {
                    vault::search(&input)?;
                } else {
                    self.log.push("⚠ введите запрос".into());
                }
            }
            "Экспорт JSON" => vault::export(false)?,
            "Мастер-пароль" => vault::change_master()?,
            "Доктор" => crate::cmd_doctor()?,
            _ => {}
        }
        Ok(())
    }

    fn ui(&mut self, f: &mut Frame) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(5)].as_ref())
            .split(f.area());

        // левая колонка — меню
        let left = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)].as_ref())
            .split(chunks[0]);

        let items: Vec<ListItem> = self
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| {
                let style = if i == self.selected {
                    Style::default().fg(Color::Black).bg(Color::Cyan)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(Span::styled(
                    format!("{} — {}", it.label, it.desc),
                    style,
                )))
                .style(style)
            })
            .collect();

        let menu = List::new(items).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 🖤 black-box "),
        );
        f.render_widget(menu, left[0]);

        // правая колонка — лог/подсказки или ввод
        if let Some(ref mode) = self.input_mode {
            let prompt = match mode {
                InputMode::Text(s) => Paragraph::new(format!("Введите значение: {}", s))
                    .block(Block::default().borders(Borders::ALL).title(" Ввод ")),
                InputMode::Password(s) => {
                    Paragraph::new(format!("Секрет (скрытый): {}", "*".repeat(s.len())))
                        .block(Block::default().borders(Borders::ALL).title(" Секрет "))
                }
            };
            f.render_widget(prompt, left[1]);
        } else {
            let log: Vec<Line> = self.log.iter().map(|s| Line::from(s.clone())).collect();
            let info =
                Paragraph::new(log).block(Block::default().borders(Borders::ALL).title(" Лог "));
            f.render_widget(info, left[1]);
        }

        // нижняя строка — статус/подсказки
        let _footer = Block::default()
            .borders(Borders::ALL)
            .title(format!(" v{} ", env!("CARGO_PKG_VERSION")));
        let hint = Paragraph::new("↑/↓ выбрать • Enter выполнить • q выйти")
            .style(Style::default().fg(Color::DarkGray));
        f.render_widget(hint, chunks[1]);
    }
}

pub fn run() -> Result<()> {
    let mut app = TuiApp::new();
    app.run()
}
