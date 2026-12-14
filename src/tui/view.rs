use super::*;
use ratatui::{
    layout::{
        Constraint::{Length, Min},
        Layout, Rect,
    },
    style::{Color, Style, Stylize},
    text::Line,
    widgets::{Block, Borders, Clear, List, ListState, Padding, Paragraph, Wrap},
    Frame,
};
const PINK: Color = Color::Rgb(255, 105, 180);
const CYAN: Color = Color::Rgb(120, 215, 255);
const GREEN: Color = Color::Rgb(130, 235, 160);
const DIM: Color = Color::Rgb(150, 150, 165);
const SURFACE: Color = Color::Rgb(28, 28, 40);
fn panel(title: &str, color: Color) -> Block<'_> {
    // Vertical box glyphs leave gaps with extra terminal line spacing.
    Block::default()
        .borders(Borders::TOP | Borders::BOTTOM)
        .padding(Padding::horizontal(1))
        .border_style(Style::new().fg(color))
        .title(Line::from(title).fg(color).bold())
}
fn suffix(s: &str, n: usize) -> String {
    s.chars()
        .skip(s.chars().count().saturating_sub(n))
        .collect()
}
impl App {
    fn detail(&self) -> String {
        if let Some(e) = self.current() {
            let mut text = format!(
                "{}  ·  {}\n{}\n\n",
                if e.name.is_empty() {
                    "Результат"
                } else {
                    &e.name
                },
                catalog::title(&e.kind),
                e.created
            );
            let show = |i| self.revealed.is_some() && self.field == i && self.modal.is_none();
            let mut fields = vec![(catalog::secret(&e.kind), &e.secret, true)];
            for (k, v) in &e.fields {
                fields.push((actions::label(k), v, vault::is_sensitive_field(k)));
            }
            for i in
                std::iter::once(self.field).chain((0..fields.len()).filter(|i| *i != self.field))
            {
                let (label, v, secret) = fields[i];
                let marker = if self.field == i { "▸" } else { " " };
                text.push_str(&format!(
                    "{marker} {label}: {}\n\n",
                    if secret && !show(i) {
                        "••••••••"
                    } else {
                        v.as_str()
                    }
                ));
            }
            return text;
        }
        let name = vault::vault_name();
        match self.page {

            Page::Home => match self.items().get(self.cursor).map(|item|&item.1){
                Some(Action::Need(Job::Open))=>"Все записи. Нажмите / для поиска по названию, типу, категории и открытым полям.",
                Some(Action::Browse(_))=>"Отметьте запись клавишей F. Здесь появятся самые нужные записи этой базы.",
                Some(Action::Go(Page::Categories(_)))=>"Выберите категорию. Внутри можно искать, переключать типы и добавлять записи.",
                Some(Action::Need(Job::Add))=>"Выберите категорию и шаблон. Пароли и личные данные вводите только в скрытое поле.",
                Some(Action::Go(Page::Manage))=>"Смена базы и мастер-пароля, импорт, восстановление, резервные копии.",
                Some(Action::Go(Page::Password))=>"Настройте длину и символы или создайте пароль из слов.",
                Some(Action::Go(Page::Wallet))=>"SOL, BTC и ETH. Несколько ключей можно сохранить одной записью.",
                Some(Action::Start(Flow::Ssh))=>"Создать ed25519. Файлы сразу записываются в ~/.ssh/keys, сохранение в базе отдельно.",
                Some(Action::Go(Page::Seed))=>"Случайные байты в нескольких форматах. Не фраза восстановления.",
                Some(Action::Go(Page::Tools))=>"UUID, SHA-256, Base64, Hex и JSON. Обработка локально, без отправки данных в сеть.",
                Some(Action::Start(Flow::Convert))=>"Преобразовать ключ или мнемонику. Результат содержит секреты!",
                Some(Action::Doctor)=>"Версия, путь к хранилищу и буфер обмена.",
                Some(Action::Lock)=>"Заблокировать базу и вернуться к выбору хранилища.",
                Some(Action::Help)=>"Управление с клавиатуры.",_=>"Завершить работу.",
            }.into(),
            Page::Categories(adding)=>catalog::GROUPS.get(self.cursor).map(|g|{
                let names=catalog::TEMPLATES.iter().filter(|t|t.group==*g).map(|t|t.title).collect::<Vec<_>>().join("\n");
                format!("{}\n\n{names}",if adding{"Выберите категорию для новой записи"}else{"Enter — открыть записи категории"})
            }).unwrap_or_else(||"Назад".into()),
            Page::Templates(g)=>catalog::TEMPLATES.iter().filter(|t|t.group==g).nth(self.cursor).map(|t|{
                let fields=t.fields.iter().map(|k|actions::label(k)).collect::<Vec<_>>().join(", ");
                format!("{}\n\nСкрыто: {}\n\nОткрытые поля: {}, комментарий. Они видны в экспорте.\n\nEnter — добавить",t.title,t.secret,fields)
            }).unwrap_or_else(||"Назад".into()),
            Page::Tools=>tools::ALL.get(self.cursor).map(|(tool,_)|format!("{}\n\nРезультат можно показать, скопировать или сохранить.\n\nДекодирование — в текст UTF-8. Base64 и Hex не шифруют данные. JSON может изменить порядок полей и представление чисел.",tool.title())).unwrap_or_else(||"Назад".into()),
            Page::Records if self.scope==Scope::Favorites && self.visible().is_empty() && self.query.is_empty()=>"Нет избранных записей. В «Моих записях» выберите запись и нажмите F.".into(),
            Page::Records if matches!(self.scope,Scope::Group(_)) && self.visible().is_empty() && self.query.is_empty()=>"В категории пока нет записей. Нажмите A, чтобы выбрать шаблон.".into(),
            Page::Manage|Page::Backups=>{
                let last=self.backups.first().and_then(|p|p.metadata().ok()?.modified().ok()).map(|t|chrono::DateTime::<chrono::Local>::from(t).format("%d.%m.%Y %H:%M").to_string()).unwrap_or_else(||"нет".into());
                let desc=match self.items().get(self.cursor).map(|i|&i.1){
                    Some(Action::Switch(n))=>format!("Открыть: {n}"),Some(Action::Restore(p))=>format!("Восстановить в НОВОЕ хранилище. Исходный файл не изменится.\n{}",p.display()),Some(Action::Adjust(_))=>"← → Минуты для этой сессии. Постоянно: BLACKBOX_LOCK_MINUTES".into(),Some(Action::Start(Flow::Import))=>"Загрузить копию под новым именем. Понадобится пароль файла.".into(),Some(Action::Start(Flow::Recover))=>"Для сброса пароля нужны 24 слова восстановления.".into(),_=>"Действия относятся к активному хранилищу.".into()};
                format!("Активное: {name}\n{}\n\nПоследняя копия: {last}\n\n{desc}",vault::vault_path().display())
            }
            Page::Records if self.entries.is_empty()=>"Записей пока нет.\n\nВыберите «Добавить запись» или вернитесь в меню, чтобы сгенерировать пароль.".into(),
            Page::Records if self.visible().is_empty()=>"Нет совпадений. Esc — сбросить фильтр.".into(),
            Page::Records=>"Выберите запись или действие в списке.".into(),
            Page::Password|Page::Wallet|Page::Seed=>"↑ ↓  Выберите параметр\n← →  Измените значение\n\nЗатем выберите «Сгенерировать».\n\nРезультат скрыт до команды «Показать». Сохранение — по вашему выбору.".into(),
            Page::Report=>self.report.clone(),_=>String::new(),
        }
    }
    fn hints(&self) -> &'static str {
        match &self.modal{
            Some(Modal::Form(_))=>"Enter далее   Shift+Tab назад   Esc отмена",
            Some(Modal::Search(_))=>"Enter применить   Esc отмена",
            Some(Modal::Words(..))=>"Пробел отметить   Enter продолжить",
            Some(Modal::Confirm(..))=>"← → выбор   Enter подтвердить   Esc отмена",
            Some(Modal::Help)=>"Любая клавиша — закрыть",None=>match self.page{
                Page::Welcome if self.cursor < self.vaults.len()=>"↑↓ выбор   Enter открыть   F2 восстановить   Esc выход",
                Page::Welcome=>"↑↓ выбор   Enter создать   Esc выход",
                Page::Records=>"↑↓ выбор   Enter открыть   / поиск   ←→ тип   A добавить   F избранное   Esc",
                Page::Fields=>"←→ поле   R показать   C копировать   F избранное   E изменить   Del удалить",
                Page::Result=>"←→ поле   R показать   C копировать   Ctrl+S сохранить   Esc назад",
                Page::Home=>"↑↓ выбор   Enter открыть   / поиск   A добавить   F избранное   Ctrl+L блокировка",
                Page::Categories(_)|Page::Templates(_)|Page::Tools=>"↑↓ выбор   Enter открыть   Esc назад",
                Page::Report=>"PgUp/PgDn прокрутка   Esc назад",
                _=>"↑↓ выбор   ←→ параметр   Enter выбрать   Esc назад   ? помощь",
            }
        }
    }
    fn picker(&self, f: &mut Frame, area: Rect) {
        let items = self.items();
        let width = area.width.saturating_sub(4).min(52);
        let height = (items.len().min(10) as u16 + 6).min(area.height);
        let popup = Rect::new(
            area.x + (area.width - width) / 2,
            area.y + (area.height - height) / 2,
            width,
            height,
        );
        f.render_widget(Clear, popup);
        let block = panel(" Выберите хранилище ", PINK)
            .bg(SURFACE)
            .fg(Color::White);
        let inner = block.inner(popup);
        f.render_widget(block, popup);
        let [caption, list, _] = Layout::vertical([Length(2), Min(1), Length(1)]).areas(inner);
        let prompt = if self.vaults.is_empty() {
            "Хранилищ пока нет"
        } else {
            "Откройте базу или создайте новую"
        };
        f.render_widget(Paragraph::new(prompt).fg(CYAN), caption);
        let rows = items.into_iter().map(|(name, _)| Line::from(name));
        f.render_stateful_widget(
            List::new(rows)
                .highlight_symbol("▸ ")
                .highlight_style(Style::new().bg(Color::Rgb(75, 36, 58)).fg(PINK).bold()),
            list,
            &mut ListState::default().with_selected(Some(self.cursor)),
        );
    }
    pub(super) fn draw(&self, f: &mut Frame) {
        let area = f.area();
        if area.width < 48 || area.height < 15 {
            f.render_widget(Paragraph::new("Увеличьте окно до 48 × 15 или больше"), area);
            return;
        }
        let [head, main, status, keys] =
            Layout::vertical([Length(2), Min(8), Length(2), Length(2)]).areas(area);
        if self.page == Page::Welcome {
            f.render_widget(
                Paragraph::new(concat!("BLACK BOX  v", env!("CARGO_PKG_VERSION")))
                    .centered()
                    .fg(PINK)
                    .bold(),
                head,
            );
            if let Some(m) = &self.modal {
                self.overlay(f, main, m);
            } else {
                self.picker(f, main);
            }
            f.render_widget(
                Paragraph::new(self.status.as_str())
                    .centered()
                    .fg(Color::LightRed)
                    .wrap(Wrap { trim: true }),
                status,
            );
            f.render_widget(
                Paragraph::new(self.hints())
                    .centered()
                    .fg(DIM)
                    .wrap(Wrap { trim: true }),
                keys,
            );
            return;
        }
        let state = if self.master.is_some() {
            format!("Открыто   [{}]", vault::vault_name())
        } else {
            format!("Заблокировано   [{}]", vault::vault_name())
        };
        f.render_widget(
            Paragraph::new(format!(
                "  BLACK BOX  v{}   ·   {state}",
                env!("CARGO_PKG_VERSION")
            ))
            .fg(PINK)
            .bold()
            .wrap(Wrap { trim: true }),
            head,
        );
        let title = match self.page {
            Page::Home => " Меню ",
            Page::Welcome => unreachable!("picker rendered separately"),
            Page::Manage => " Управление ",
            Page::Backups => " Резервные копии ",
            Page::Password => " Пароль ",
            Page::Wallet => " Кошелёк ",
            Page::Seed => " Seed ",
            Page::Result => " Результат ",
            Page::Records => self.scope.label(),
            Page::Categories(true) => " Новая запись ",
            Page::Categories(false) => " Категории ",
            Page::Templates(g) => g,
            Page::Tools => " Утилиты разработчика ",
            Page::Fields => " Запись ",
            Page::Report => " Отчёт ",
        };
        let width = if self.page == Page::Report {
            0
        } else {
            (area.width * 2 / 5).clamp(28, 40)
        };
        let [left, right] = Layout::horizontal([Length(width), Min(18)])
            .spacing(u16::from(width > 0))
            .areas(main);
        let items = self.items();
        let mut rows = vec![];
        let mut selected = 0;
        for (i, (s, _)) in items.into_iter().enumerate() {
            let section = match (self.page, i) {
                (Page::Home, 0) => Some("  ХРАНИЛИЩЕ"),
                (Page::Home, 5) => Some("  ГЕНЕРАТОРЫ"),
                (Page::Home, 9) => Some("  ИНСТРУМЕНТЫ"),
                (Page::Tools, 0) => Some("  UUID И ХЕШИ"),
                (Page::Tools, 2) => Some("  КОДИРОВКИ"),
                (Page::Tools, 6) => Some("  JSON"),
                _ => None,
            };
            if let Some(section) = section.filter(|_| left.height >= 14) {
                rows.push(Line::from(section).fg(CYAN).bold());
            }
            if i == self.cursor {
                selected = rows.len();
            }
            rows.push(Line::from(s));
        }
        let list = List::new(rows)
            .block(panel(title, PINK).bg(SURFACE).fg(Color::White))
            .highlight_symbol("▸ ")
            .highlight_style(Style::new().bg(Color::Rgb(58, 32, 52)).fg(PINK).bold());
        if width > 0 {
            f.render_stateful_widget(
                list,
                left,
                &mut ListState::default().with_selected(Some(selected)),
            );
        }
        let heading = if self.page == Page::Records {
            format!(
                " {} · {} ",
                catalog::title(self.kinds().get(self.kind).unwrap_or(&"Все типы")),
                self.visible().len()
            )
        } else if self.revealed.is_some() {
            " Видно 15 секунд ".into()
        } else {
            " Детали ".into()
        };
        let detail = self.detail();
        let lines = detail
            .lines()
            .map(|s| {
                Line::from(s)
                    .width()
                    .max(1)
                    .div_ceil(right.width.saturating_sub(2).max(1) as usize)
            })
            .sum::<usize>();
        let offset = self
            .scroll
            .min(lines.saturating_sub(right.height.saturating_sub(3) as usize) as u16);
        f.render_widget(
            Paragraph::new(detail)
                .block(panel(&heading, CYAN))
                .wrap(Wrap { trim: false })
                .scroll((offset, 0)),
            right,
        );
        let msg = if matches!(self.modal, Some(Modal::Search(_)))
            || self.page == Page::Records && !self.query.is_empty() && self.status.is_empty()
        {
            format!(
                "Поиск: {}",
                suffix(&self.query, area.width.saturating_sub(10) as usize)
            )
        } else {
            self.status.clone()
        };
        f.render_widget(
            Paragraph::new(msg)
                .fg(if self.status.starts_with("Ошибка") {
                    Color::LightRed
                } else {
                    GREEN
                })
                .wrap(Wrap { trim: true }),
            status,
        );
        f.render_widget(
            Paragraph::new(self.hints())
                .fg(DIM)
                .wrap(Wrap { trim: true }),
            keys,
        );
        if let Some(m) = &self.modal {
            self.overlay(f, main, m);
        }
    }
    fn overlay(&self, f: &mut Frame, area: Rect, m: &Modal) {
        let w = area.width.min(74);
        let h = area.height.min(12);
        let popup = Rect::new(
            area.x + (area.width - w) / 2,
            area.y + (area.height - h) / 2,
            w,
            h,
        );
        let (title,text)=match m{
            Modal::Search(_)=>return,
            Modal::Form(form)=>{
                let input=if form.hidden(){"•".repeat(form.value.chars().count().min(w as usize))}else{form.value.clone()};
                let note=if matches!(form.flow,Flow::Unlock(_)){
                    let hint = vault::hint().ok().flatten().map(|s|format!("\nПодсказка: {s}")).unwrap_or_default();
                    format!("Хранилище: {}{hint}", vault::vault_name())
                }else{String::new()};
                (" Ввод ",format!("{}\n\n› {}▏\n\n{note}",form.title(),suffix(&input,w.saturating_sub(7) as usize)))
            }
            Modal::Confirm(text,_,yes)=>(" Подтверждение ",format!("{text}\n\n{}",if *yes{"  Нет     [ Да ]"}else{"[ Нет ]     Да"})),
            Modal::Words(words,_,checked)=>{
                f.render_widget(Clear,area);
                let mut text="Запишите по порядку. Повторного показа не будет.\n".to_string();
                for (i,word) in words.split_whitespace().enumerate(){text.push_str(&format!("{:2}. {:9}",i+1,word));if i%3==2{text.push('\n');}}
                text.push_str(if *checked{"[✓] Я записал все 24 слова"}else{"[ ] Я записал все 24 слова"});
                if area.height<13 || area.width<52 {text="Увеличьте окно до 52 × 19".into();}
                f.render_widget(Paragraph::new(text).block(panel(" Восстановление · храните отдельно ",PINK)),area);return;
            }
            Modal::Help=>(" Помощь ",format!("{}\n\n↑ ↓ выбор · Enter действие · Esc назад\nTab / ← → выбор поля · PgUp/PgDn прокрутка\nCtrl+L блокировка · V хранилища · Q выход\nАвтоблокировка через {} мин без ввода.\nСекрет скрывается через 15 секунд.",self.hints_for_page(),self.settings.minutes)),
        };
        f.render_widget(Clear, area);
        f.render_widget(
            Paragraph::new(text)
                .block(panel(title, PINK).bg(SURFACE).fg(Color::White))
                .wrap(Wrap { trim: false }),
            popup,
        );
    }
    fn hints_for_page(&self) -> &'static str {
        match self.page{Page::Records|Page::Fields=>"/ поиск · A добавить · E изменить · Del удалить\nR показать · C копировать · B резервная копия",Page::Result=>"Ctrl+S сохранить · C копировать · R показать",_=>"Все действия доступны в меню.\nПараметры меняются стрелками ← → или пробелом."}
    }
}
