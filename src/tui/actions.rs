use super::*;
use Action::*;
use Field::*;

const COINS: [&str; 3] = ["sol", "btc", "eth"];
fn flag(v: bool) -> &'static str {
    if v {
        "[✓]"
    } else {
        "[ ]"
    }
}

impl App {
    pub(super) fn kinds(&self) -> Vec<&str> {
        let mut kinds: Vec<_> = self
            .entries
            .iter()
            .filter(|e| self.scope.accepts(e))
            .map(|e| e.kind.as_str())
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        kinds.insert(0, "Все типы");
        kinds
    }
    pub(super) fn visible(&self) -> Vec<usize> {
        let q = self.query.to_lowercase();
        let kinds = self.kinds();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                self.scope.accepts(e)
                    && (self.kind == 0 || kinds.get(self.kind) == Some(&e.kind.as_str()))
                    && catalog::matches(e, &q)
            })
            .map(|(i, _)| i)
            .collect()
    }
    pub(super) fn sync_selection(&mut self) {
        self.selected = self
            .visible()
            .get(self.cursor)
            .copied()
            .unwrap_or(usize::MAX);
        self.field = 0;
        self.revealed = None;
        self.scroll = 0;
    }
    pub(super) fn records(&mut self, id: Option<&str>) {
        self.go(Page::Records);
        let visible = self.visible();
        self.cursor = id
            .and_then(|id| visible.iter().position(|i| self.entries[*i].id == id))
            .unwrap_or(0);
        self.sync_selection();
    }
    pub(super) fn current(&self) -> Option<&Entry> {
        match self.page {
            Page::Result => self.result.as_ref(),
            Page::Records | Page::Fields => self.entries.get(self.selected),
            _ => None,
        }
    }
    pub(super) fn value(&self) -> Option<&str> {
        let e = self.current()?;
        if self.field == 0 {
            Some(&e.secret)
        } else {
            e.fields.get(self.field - 1).map(|(_, v)| v.as_str())
        }
    }
    pub(super) fn items(&self) -> Vec<(String, Action)> {
        let s = &self.settings;
        let mut out = Vec::new();
        let mut add = |name: &str, action| out.push((name.to_string(), action));
        match self.page {
            Page::Welcome => {
                for name in &self.vaults {
                    add(name, Switch(name.clone()));
                }
                add("+ Создать хранилище", Start(Flow::Create(Job::Open)));
            }
            Page::Home => {
                add("Мои записи", Need(Job::Open));
                add("Избранное", Browse(Scope::Favorites));
                add("Категории", Go(Page::Categories(false)));
                add("+ Добавить запись", Need(Job::Add));
                add("Управление", Go(Page::Manage));
                add("Пароль", Go(Page::Password));
                add("Кошелёк", Go(Page::Wallet));
                add("SSH-ключ", Start(Flow::Ssh));
                add("Seed", Go(Page::Seed));
                add("Утилиты разработчика", Go(Page::Tools));
                add("Конвертер ключей", Start(Flow::Convert));
                add("Диагностика", Doctor);
                add("Заблокировать", Lock);
                add("Помощь", Help);
                add("Выход", Quit);
            }
            Page::Categories(adding) => {
                for g in catalog::GROUPS {
                    let group = Scope::Group(g);
                    if adding {
                        add(g, Go(Page::Templates(g)));
                    } else {
                        let n = self.entries.iter().filter(|e| group.accepts(e)).count();
                        add(&format!("{g} · {n}"), Browse(group));
                    }
                }
                add("Назад", Back);
            }
            Page::Templates(group) => {
                for t in catalog::TEMPLATES.iter().filter(|t| t.group == group) {
                    add(t.title, Start(Flow::New(t.kind)));
                }
                add("Назад", Back);
            }
            Page::Tools => {
                for (tool, name) in tools::ALL {
                    add(name, Tool(tool));
                }
                add("Назад", Back);
            }
            Page::Manage => {
                for name in &self.vaults {
                    add(
                        &format!(
                            "{} {name}",
                            if name == &vault::vault_name() {
                                "✓"
                            } else {
                                "·"
                            }
                        ),
                        Switch(name.clone()),
                    );
                }
                add("+ Создать хранилище", Start(Flow::Create(Job::Open)));
                add("Импорт .blk", Start(Flow::Import));
                if vault::vault_exists(&vault::vault_name()) {
                    add("Сменить мастер-пароль", Need(Job::Change));
                    add("Подсказка к паролю", Need(Job::Hint));
                    add("Восстановить доступ", Start(Flow::Recover));
                    add("Резервные копии", Go(Page::Backups));
                    add("Показать JSON без секретов", Need(Job::Export));
                }
                add(
                    &format!("Автоблокировка: {} мин", s.minutes),
                    Adjust(Timeout),
                );
                add("Назад", Back);
            }
            Page::Backups => {
                add("Создать копию", Backup);
                for p in &self.backups {
                    add(
                        &p.file_name().unwrap_or_default().to_string_lossy(),
                        Restore(p.clone()),
                    );
                }
                add("Назад", Back);
            }
            Page::Records => {
                for i in self.visible() {
                    let e = &self.entries[i];
                    add(
                        &format!("{}{}", if e.favorite { "★ " } else { "" }, e.name),
                        Select(i),
                    );
                }
                add("+ Добавить запись", Need(Job::Add));
                add("Поиск", Search);
                add("Тип записи  ← →", Adjust(Kind));
                add("Резервная копия", Backup);
                add("Назад", Back);
            }
            Page::Fields | Page::Result => {
                if self.page == Page::Result {
                    add("Сохранить", Need(Job::Save));
                }
                add(
                    if self.revealed.is_some() {
                        "Скрыть"
                    } else {
                        "Показать"
                    },
                    Reveal,
                );
                add("Копировать поле", Copy);
                if let Some(e) = self.current() {
                    for (idx, label) in std::iter::once(catalog::secret(&e.kind))
                        .chain(e.fields.iter().map(|(k, _)| label(k)))
                        .enumerate()
                    {
                        add(
                            &format!("{} {label}", if self.field == idx { "●" } else { "·" }),
                            Select(idx),
                        );
                    }
                }
                if self.page == Page::Fields {
                    add(
                        if self.current().is_some_and(|e| e.favorite) {
                            "Убрать из избранного"
                        } else {
                            "В избранное"
                        },
                        Favorite,
                    );
                    add("Изменить", Edit);
                    add("Удалить", Delete);
                } else if self.origin != Page::Tools {
                    add("Сгенерировать ещё", Again);
                }
                add("Назад", Back);
            }
            Page::Password => {
                add("Сгенерировать", Generate);
                add(
                    &format!(
                        "{}  ◀ {} ▶",
                        if s.phrase { "Слов" } else { "Длина" },
                        if s.phrase { s.phrase_len } else { s.pw.len }
                    ),
                    Adjust(Length),
                );
                add(
                    &format!("{} Пароль из слов", flag(s.phrase)),
                    Adjust(Phrase),
                );
                if !s.phrase {
                    add(&format!("{} Заглавные", flag(s.pw.upper)), Adjust(Upper));
                    add(&format!("{} Цифры", flag(s.pw.digits)), Adjust(Digits));
                    add(
                        &format!("{} Спецсимволы", flag(s.pw.symbols)),
                        Adjust(Symbols),
                    );
                }
                add("Назад", Back);
            }
            Page::Wallet => {
                add("Сгенерировать", Generate);
                add(
                    &format!("Монета  ◀ {} ▶", COINS[s.coin].to_uppercase()),
                    Adjust(Coin),
                );
                add(&format!("Ключей  ◀ {} ▶", s.count), Adjust(Count));
                add(&format!("{} Мнемоника", flag(s.mnemonic)), Adjust(Mnemonic));
                if s.mnemonic {
                    add(&format!("Слов  ◀ {} ▶", s.words), Adjust(Words));
                }
                add("Назад", Back);
            }
            Page::Seed => {
                add("Сгенерировать", Generate);
                add(&format!("Байт  ◀ {} ▶", s.bytes), Adjust(Bytes));
                add("Назад", Back);
            }
            Page::Report => {
                add("Назад", Back);
            }
        }
        out
    }
    pub(super) fn adjust(&mut self, f: Field, next: bool) {
        let s = &mut self.settings;
        let by = |n: usize, min: usize, max: usize, delta: usize| {
            if next {
                (n + delta).min(max)
            } else {
                n.saturating_sub(delta).max(min)
            }
        };
        match f {
            Length if s.phrase => s.phrase_len = by(s.phrase_len, 3, 24, 1),
            Length => s.pw.len = by(s.pw.len, 8, 256, 1),
            Upper => s.pw.upper ^= true,
            Digits => s.pw.digits ^= true,
            Symbols => s.pw.symbols ^= true,
            Phrase => s.phrase ^= true,
            Coin => s.coin = step(s.coin, 3, next),
            Count => s.count = by(s.count, 1, 20, 1),
            Mnemonic => s.mnemonic ^= true,
            Words => s.words = by(s.words, 12, 24, 3),
            Bytes => s.bytes = by(s.bytes, 16, 64, 1),
            Timeout => s.minutes = by(s.minutes, 1, 120, 1),
            Kind => {
                self.kind = step(self.kind, self.kinds().len(), next);
                self.cursor = 0;
                self.sync_selection();
            }
        }
    }
    pub(super) fn generated(&mut self, e: Entry) {
        self.origin = self.page;
        self.result = Some(e);
        self.go(Page::Result);
    }
    pub(super) fn report(&mut self, text: String) {
        self.return_to = self.page;
        self.report = text;
        self.go(Page::Report);
    }
    pub(super) fn need(&mut self, job: Job) -> Result<()> {
        if !vault::vault_exists(&vault::vault_name()) {
            self.master = None;
            self.entries.clear();
            self.form(Flow::Create(job));
        } else if self.master.is_none() {
            self.form(Flow::Unlock(job));
        } else {
            self.resume(job)?;
        }
        Ok(())
    }
    pub(super) fn resume(&mut self, job: Job) -> Result<()> {
        match job {
            Job::Open => {
                self.entries = ui::load(self.password()?)?;
                self.records(None);
            }
            Job::Add => {
                self.add_from = self.page;
                if let Scope::Group(g) = self.scope {
                    self.go(Page::Templates(g));
                } else {
                    self.go(Page::Categories(true));
                }
            }
            Job::Save => self.form(Flow::Save),
            Job::Hint => self.form(Flow::Hint),
            Job::Change => self.form(Flow::Change),
            Job::Export => self.report(ui::export(self.password()?)?),
        }
        Ok(())
    }
    pub(super) fn password(&self) -> Result<&str> {
        self.master
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("Хранилище закрыто"))
    }
    pub(super) fn act(&mut self, action: Action) -> Result<()> {
        match action {
            Go(page) => self.go(page),
            Browse(scope) => {
                self.entries = ui::load(self.password()?)?;
                self.scope = scope;
                self.kind = 0;
                self.query.clear();
                self.records(None);
            }
            Favorite => {
                if let Some(e) = self.current() {
                    let id = e.id.clone();
                    let favorite = ui::toggle_favorite(self.password()?, &id)?;
                    self.entries[self.selected].favorite = favorite;
                    self.revealed = None;
                    if self.scope == Scope::Favorites && !favorite {
                        self.kind = 0;
                        self.records(None);
                    }
                    self.status = if favorite {
                        "Добавлено в избранное"
                    } else {
                        "Убрано из избранного"
                    }
                    .into();
                }
            }
            Tool(tool) if tool == tools::Tool::Uuid => self.generated(tool.apply("")?),
            Tool(tool) => self.form(Flow::Transform(tool)),
            Start(flow) => self.form(flow),
            Need(Job::Add) => self.resume(Job::Add)?,
            Need(job) => self.need(job)?,
            Switch(name) => {
                ensure!(vault::valid_name(&name), "Недопустимое имя");
                ensure!(vault::vault_exists(&name), "Файл хранилища не найден");
                if self.page == Page::Welcome || name != vault::vault_name() {
                    std::env::set_var("BLACKBOX_VAULT", name);
                    if self.page != Page::Welcome {
                        self.lock();
                    }
                    self.form(Flow::Unlock(Job::Open));
                    return Ok(());
                }
                self.need(Job::Open)?;
            }
            Restore(path) => self.form(Flow::Restore(path)),
            Backup => {
                let path = ui::backup()?;
                self.backups = ui::backups();
                self.status = format!(
                    "Копия: {}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                );
            }
            Lock => self.lock(),
            Adjust(f) => self.adjust(f, true),
            Generate => {
                let s = &self.settings;
                let entry = match self.page {
                    Page::Password => Entry {
                        kind: "password".into(),
                        secret: if s.phrase {
                            password::generate_passphrase(s.phrase_len, "-")?
                        } else {
                            password::generate(&s.pw)?
                        },
                        ..Entry::default()
                    },
                    Page::Wallet => generate::wallet(COINS[s.coin], s.count, s.mnemonic, s.words)?,
                    Page::Seed => generate::seed(s.bytes)?,
                    _ => return Ok(()),
                };
                self.generated(entry);
            }
            Reveal => {
                self.revealed = if self.revealed.is_none() {
                    Some(Instant::now())
                } else {
                    None
                };
                self.scroll = 0;
            }
            Copy => {
                if let Some(value) = self.value() {
                    clipboard::copy(value)?;
                    self.status = "Скопировано · автоочистка через 30 с".into();
                }
            }
            Edit if self.current().is_some() => self.form(Flow::Edit),
            Delete if self.current().is_some() => {
                self.modal = Some(Modal::Confirm(
                    format!("Удалить «{}»?", self.current().unwrap().name),
                    Delete,
                    false,
                ))
            }
            Edit | Delete => {}
            Search => {
                if self.page == Page::Home {
                    self.scope = Scope::All;
                    self.query.clear();
                    self.kind = 0;
                    self.records(None);
                }
                self.modal = Some(Modal::Search(self.query.clone()));
            }
            Select(i) if self.page == Page::Records => {
                self.selected = i;
                self.go(Page::Fields);
            }
            Select(i) => {
                self.field = i;
                self.revealed = None;
                self.scroll = 0;
            }
            Help => self.modal = Some(Modal::Help),
            Doctor => self.report(format!(
                "ОС: {}\nВерсия: {}\nФайл: {}\nХранилище: {}\nБуфер обмена: {}",
                std::env::consts::OS,
                env!("CARGO_PKG_VERSION"),
                vault::vault_path().display(),
                if vault::vault_path().exists() {
                    "есть"
                } else {
                    "не создано"
                },
                if crate::clipboard_available() {
                    "доступен"
                } else {
                    "не найден"
                }
            )),
            Again | Quit | Back if self.result.is_some() => {
                self.modal = Some(Modal::Confirm(
                    "Отбросить несохранённый результат?".into(),
                    action,
                    false,
                ))
            }
            Back => match self.page {
                Page::Home => {}
                Page::Templates(group) if self.scope == Scope::Group(group) => self.records(None),
                Page::Templates(group) => {
                    self.go(Page::Categories(true));
                    self.cursor = catalog::GROUPS
                        .iter()
                        .position(|g| *g == group)
                        .unwrap_or(0);
                }
                Page::Categories(true) if self.add_from == Page::Records => self.records(None),
                Page::Records if self.query.is_empty() && self.kind == 0 => {
                    let category = matches!(self.scope, Scope::Group(_));
                    self.scope = Scope::All;
                    self.go(if category {
                        Page::Categories(false)
                    } else {
                        Page::Home
                    });
                }
                Page::Fields => {
                    let id = self.current().map(|e| e.id.clone());
                    self.records(id.as_deref());
                }
                Page::Records if !self.query.is_empty() || self.kind != 0 => {
                    self.query.clear();
                    self.kind = 0;
                    self.records(None);
                }
                Page::Backups => self.go(Page::Manage),
                Page::Report => self.go(self.return_to),
                _ => self.go(Page::Home),
            },
            Quit => self.running = false,
            Again => {}
        }
        Ok(())
    }
    pub(super) fn confirmed(&mut self, action: Action) -> Result<()> {
        if matches!(action, Delete) {
            if let Some(e) = self.current() {
                let pos = self
                    .visible()
                    .iter()
                    .position(|i| *i == self.selected)
                    .unwrap_or(0);
                ui::delete(self.password()?, &e.id)?;
                self.entries.remove(self.selected);
                if self.kind >= self.kinds().len() {
                    self.kind = 0;
                }
                self.go(Page::Records);
                self.cursor = pos.min(self.visible().len().saturating_sub(1));
                self.sync_selection();
                self.status = "Запись удалена".into();
            }
        } else {
            self.result = None;
            self.go(self.origin);
            match action {
                Quit => self.running = false,
                Again if self.origin == Page::Home => self.form(Flow::Ssh),
                Again => self.act(Generate)?,
                _ => {}
            }
        }
        Ok(())
    }
}
pub(super) fn label(k: &str) -> &str {
    match k {
        "note" => "Комментарий",
        "login" => "Логин",
        "url" => "Сайт",
        _ => k,
    }
}
