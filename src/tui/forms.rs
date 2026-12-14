use super::*;
use Flow::*;
use KeyCode::*;

#[derive(PartialEq, Eq, Clone, Copy)]
enum Input {
    VaultName,
    NewPassword,
    Repeat,
    Hint,
    Master,
    Mnemonic,
    File,
    EntryName,
    Secret,
    Meta(&'static str),
    Note,
    Key,
    Server,
}
use Input::{
    EntryName, File, Key, Master, Mnemonic, NewPassword, Note, Repeat, Secret, Server, VaultName,
};

pub(super) struct Form {
    pub(super) flow: Flow,
    steps: Vec<Input>,
    secret_label: &'static str,
    values: Vec<String>,
    pub(super) value: String,
}
impl Form {
    fn input(&self) -> Input {
        self.steps[self.values.len()]
    }
    pub(super) fn title(&self) -> String {
        let title = match self.input() {
            VaultName => "Имя хранилища · новое, A–Z, a–z, 0–9, - и _",
            NewPassword => "Новый мастер-пароль · минимум 8 символов",
            Repeat => "Повторите новый мастер-пароль",
            Input::Hint => "Подсказка · хранится открыто, пусто = без подсказки",
            Master => "Мастер-пароль",
            Mnemonic => "Введите 24 слова восстановления через пробел",
            File => "Путь к файлу .blk · импорт в новое хранилище",
            EntryName => "Имя записи",
            Secret if matches!(self.flow, Edit) => {
                return format!(
                    "{} / {}   {} · пусто = оставить прежнее",
                    self.values.len() + 1,
                    self.steps.len(),
                    self.secret_label
                )
            }
            Secret => self.secret_label,
            Input::Meta(k) => {
                return format!(
                    "{} / {}   {} · необязательно, без секретов",
                    self.values.len() + 1,
                    self.steps.len(),
                    actions::label(k)
                )
            }
            Note => "Комментарий · необязательно, без секретов",
            Key if matches!(self.flow, Transform(_)) => "Текст для обработки · скрытый ввод",
            Key => "Приватный ключ или мнемоника",
            Server => "Имя SSH-ключа · запись в ~/.ssh/keys/<имя>.pk",
        };
        format!("{} / {}   {title}", self.values.len() + 1, self.steps.len())
    }
    pub(super) fn hidden(&self) -> bool {
        matches!(
            self.input(),
            NewPassword | Repeat | Master | Mnemonic | Secret | Key
        )
    }
    fn get(&self, k: Input) -> &str {
        self.steps
            .iter()
            .position(|i| *i == k)
            .and_then(|i| self.values.get(i))
            .map_or("", String::as_str)
    }
    fn prefill(&mut self, app: &App) {
        let input = self.input();
        self.value = String::new();
        if input == VaultName
            && matches!(self.flow, Create(_))
            && !vault::vault_exists(&vault::vault_name())
        {
            self.value = vault::vault_name();
        }
        if input == Input::Hint && matches!(self.flow, Hint) {
            self.value = vault::hint().ok().flatten().unwrap_or_default();
        }
        if !matches!(self.flow, Edit | Save) {
            return;
        }
        if let Some(e) = app.current() {
            if input == EntryName {
                self.value = e.name.clone();
            }
            if let Some(k) = meta(input) {
                if let Some((_, v)) = e.fields.iter().find(|(key, _)| key == k) {
                    self.value = v.clone();
                }
            }
        }
    }
    fn check(&mut self) -> Result<()> {
        if !self.hidden() {
            self.value = self.value.trim().into();
        }
        match self.input() {
            VaultName => {
                ensure!(
                    vault::valid_name(&self.value),
                    "Имя: 1–40 латинских букв, цифр, - или _"
                );
                ensure!(
                    !vault::vault_exists(&self.value),
                    "Хранилище уже существует. Выберите другое имя"
                );
            }
            NewPassword if self.value.chars().count() < 8 => {
                self.value.clear();
                anyhow::bail!("Минимум 8 символов")
            }
            Repeat if self.value != self.get(NewPassword) => {
                self.values.pop();
                self.value.clear();
                anyhow::bail!("Пароли не совпадают. Введите новый пароль ещё раз")
            }
            EntryName | Server | File | Master | Key | Mnemonic => {
                ensure!(!self.value.is_empty(), "Заполните поле")
            }
            Secret if matches!(self.flow, New(_)) => {
                ensure!(!self.value.is_empty(), "Заполните секретное поле")
            }
            _ => {}
        }
        Ok(())
    }
}
fn meta(i: Input) -> Option<&'static str> {
    match i {
        Note => Some("note"),
        Input::Meta(k) => Some(k),
        _ => None,
    }
}
impl App {
    pub(super) fn form(&mut self, flow: Flow) {
        self.revealed = None;
        let template = match flow {
            New(kind) => catalog::find(kind),
            Save | Edit => self.current().and_then(|e| catalog::find(&e.kind)),
            _ => None,
        };
        let steps = match flow {
            Create(_) => vec![VaultName, NewPassword, Repeat, Input::Hint],
            Unlock(_) => vec![Master],
            Change => vec![NewPassword, Repeat],
            Recover => vec![Mnemonic, NewPassword, Repeat],
            Hint => vec![Input::Hint],
            Import => vec![File, VaultName, Master],
            Restore(_) => vec![VaultName, Master],
            New(_) | Save | Edit => {
                let mut v = vec![EntryName];
                if let Some(t) = template {
                    if !matches!(flow, Save) {
                        v.push(Secret);
                    }
                    v.extend(t.fields.iter().map(|k| Input::Meta(k)));
                }
                v.push(Note);
                v
            }
            Ssh => vec![Server],
            Convert | Transform(_) => vec![Key],
        };
        let mut f = Form {
            secret_label: template.map_or("Секрет", |t| t.secret),
            flow,
            steps,
            values: vec![],
            value: String::new(),
        };
        f.prefill(self);
        self.modal = Some(Modal::Form(f));
    }
    pub(super) fn paste(&mut self, s: &str) {
        self.last = Instant::now();
        let multiline = matches!(&self.modal,Some(Modal::Form(f)) if f.input()==Secret || matches!(f.flow,Transform(_)));
        if s.chars()
            .any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\r' | '\t')))
        {
            self.status = "Вставьте одну строку без управляющих символов".into();
            return;
        }
        match self.modal.as_mut() {
            Some(Modal::Form(f)) => f.value.push_str(s),
            Some(Modal::Search(_)) => {
                self.query.push_str(s);
                self.cursor = 0;
                self.sync_selection();
            }
            _ => {}
        }
    }
    pub(super) fn modal_key(&mut self, m: Modal, raw: KeyCode, code: KeyCode) -> Result<()> {
        match m {
            Modal::Form(mut f) => {
                match raw {
                    Esc => return Ok(()),
                    Backspace => {
                        f.value.pop();
                    }
                    Char(c) if !c.is_control() => f.value.push(c),
                    BackTab if !f.values.is_empty() => {
                        f.value = f.values.pop().unwrap();
                        if f.hidden() {
                            f.value.clear();
                        }
                    }
                    Enter => {
                        if let Err(e) = f.check() {
                            self.modal = Some(Modal::Form(f));
                            return Err(e);
                        }
                        f.values.push(std::mem::take(&mut f.value));
                        if f.values.len() == f.steps.len() {
                            if let Err(e) = self.finish(&f) {
                                if matches!(f.flow, Unlock(_) | Import | Restore(_)) {
                                    f.values.pop();
                                    self.modal = Some(Modal::Form(f));
                                } else if matches!(f.flow, New(_) | Save | Edit) {
                                    f.values.clear();
                                    f.prefill(self);
                                    self.modal = Some(Modal::Form(f));
                                }
                                return Err(e);
                            }
                            return Ok(());
                        }
                        f.prefill(self);
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Form(f));
            }
            Modal::Confirm(text, action, mut yes) => {
                match code {
                    Esc => return Ok(()),
                    Enter => {
                        if yes {
                            self.confirmed(action)?;
                        }
                        return Ok(());
                    }
                    Left | Right | Up | Down | Tab | Char(' ') => yes = !yes,
                    _ => {}
                }
                self.modal = Some(Modal::Confirm(text, action, yes));
            }
            Modal::Words(words, job, mut checked) => {
                match code {
                    Enter if checked && self.page == Page::Welcome => return self.enter_home(),
                    Enter if checked => return self.resume(job),
                    Char(' ') | Right | Left | Down | Up => checked = !checked,
                    _ => {}
                }
                self.modal = Some(Modal::Words(words, job, checked));
            }
            Modal::Search(old) => {
                match raw {
                    Esc => self.query.clone_from(&old),
                    Enter => {}
                    Backspace => {
                        self.query.pop();
                    }
                    Char(c) => self.query.push(c),
                    _ => {}
                }
                self.cursor = 0;
                self.sync_selection();
                if !matches!(raw, Esc | Enter) {
                    self.modal = Some(Modal::Search(old));
                }
            }
            Modal::Help => {}
        }
        Ok(())
    }
    fn enter_home(&mut self) -> Result<()> {
        self.password()?;
        self.home = 0;
        self.go(Page::Home);
        Ok(())
    }
    fn finish(&mut self, f: &Form) -> Result<()> {
        match &f.flow {
            Create(job) => {
                let name = f.get(VaultName);
                let old = vault::vault_name();
                ensure!(!vault::vault_exists(name), "Хранилище уже существует");
                std::env::set_var("BLACKBOX_VAULT", name);
                let words = match ui::create(f.get(NewPassword), f.get(Input::Hint)) {
                    Ok(s) => s,
                    Err(e) => {
                        std::env::set_var("BLACKBOX_VAULT", old);
                        return Err(e);
                    }
                };
                self.entries.clear();
                self.scope = Scope::All;
                self.query.clear();
                self.kind = 0;
                self.master = Some(f.get(NewPassword).into());
                self.modal = Some(Modal::Words(words, *job, false));
            }
            Unlock(job) => {
                self.entries = ui::load(f.get(Master))?;
                self.master = Some(f.get(Master).into());
                if self.page == Page::Welcome {
                    return self.enter_home();
                }
                if *job == Job::Open {
                    self.records(None);
                } else {
                    self.resume(*job)?;
                }
            }
            Hint => {
                ui::set_hint(f.get(Input::Hint))?;
                self.status = "Подсказка обновлена".into();
            }
            Change | Recover => {
                if matches!(f.flow, Change) {
                    ui::change(self.password()?, f.get(NewPassword))?;
                } else {
                    ui::recover(f.get(Mnemonic), f.get(NewPassword))?;
                }
                self.master = Some(f.get(NewPassword).into());
                self.status = "Пароль изменён · проверьте подсказку".into();
                if self.page == Page::Welcome {
                    self.entries = ui::load(self.password()?)?;
                    return self.enter_home();
                }
                self.resume(Job::Open)?;
            }
            Import | Restore(_) => {
                let path = if let Restore(p) = &f.flow {
                    p.clone()
                } else {
                    PathBuf::from(f.get(File))
                };
                ui::import(&path, f.get(VaultName), f.get(Master))?;
                self.lock();
                std::env::set_var("BLACKBOX_VAULT", f.get(VaultName));
                self.master = Some(f.get(Master).into());
                self.resume(Job::Open)?;
                self.status = "Открыта новая копия".into();
            }
            Ssh => {
                let item = generate::ssh(f.get(Server))?;
                self.generated(item);
                self.status = "Файлы SSH созданы · запись ещё не сохранена".into();
            }
            Convert => {
                self.report(generate::convert(f.get(Key).trim())?);
                self.revealed = Some(Instant::now());
            }
            Transform(tool) => self.generated(tool.apply(f.get(Key))?),
            New(_) | Edit | Save => {
                let mut e = if let New(kind) = f.flow {
                    Entry {
                        kind: kind.into(),
                        ..Entry::default()
                    }
                } else {
                    self.current()
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("Нет записи"))?
                };
                e.name = f.get(EntryName).into();
                if !f.get(Secret).is_empty() {
                    e.secret = f.get(Secret).into();
                }
                for k in f.steps.iter().copied().filter_map(meta) {
                    e.fields.retain(|(key, _)| key != k);
                }
                for (step, value) in f.steps.iter().zip(&f.values) {
                    if let Some(k) = meta(*step) {
                        if !value.is_empty() {
                            e.fields.push((k.into(), value.clone()));
                        }
                    }
                }
                let name = e.name.clone();
                ui::save(self.password()?, e)?;
                self.result = None;
                self.entries = match ui::load(self.password()?) {
                    Ok(entries) => entries,
                    Err(_) => {
                        self.lock();
                        self.status = "Сохранено. Откройте хранилище заново".into();
                        return Ok(());
                    }
                };
                let id = self
                    .entries
                    .iter()
                    .find(|e| e.name == name)
                    .map(|e| e.id.clone());
                if !self.visible().iter().any(|i| self.entries[*i].name == name) {
                    self.query.clear();
                    self.kind = 0;
                    if !self
                        .entries
                        .iter()
                        .any(|e| e.name == name && self.scope.accepts(e))
                    {
                        self.scope = Scope::All;
                    }
                }
                self.records(id.as_deref());
                self.status = format!("Сохранено: {name}");
            }
        }
        Ok(())
    }
}
