use super::*;
fn press(app: &mut App, code: KeyCode) {
    app.key(KeyEvent::new(code, KeyModifiers::NONE)).unwrap();
}
#[test]
fn discard_forgets_secret() {
    let mut a = App::new();
    a.go(Page::Password);
    press(&mut a, KeyCode::Enter);
    assert!(a.result.is_some());
    assert!(a.modal.is_none());
    press(&mut a, KeyCode::Esc);
    press(&mut a, KeyCode::Enter);
    assert!(a.result.is_some());
    press(&mut a, KeyCode::Esc);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Enter);
    assert!(a.result.is_none());
    a.go(Page::Wallet);
    a.key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL))
        .unwrap();
    assert!(a.modal.is_none());
}
#[test]
fn lock_clears_every_screen() {
    let mut a = App::new();
    a.master = Some("test".into());
    a.entries.push(Entry::default());
    a.go(Page::Password);
    press(&mut a, KeyCode::Enter);
    a.act(Action::Reveal).unwrap();
    a.tick(a.last + Duration::from_secs(16));
    assert!(a.revealed.is_none());
    assert!(a.result.is_some());
    a.form(Flow::Save);
    a.tick(a.last + Duration::from_secs(7201));
    assert!(a.modal.is_none() && a.result.is_none() && a.entries.is_empty() && a.master.is_none());
}
#[test]
fn russian_commands_do_not_change_text() {
    let mut a = App::new();
    a.go(Page::Records);
    press(&mut a, KeyCode::Char('ф'));
    assert_eq!(layout('ф'), 'a');
    a.form(Flow::New("password"));
    press(&mut a, KeyCode::Char('ф'));
    assert!(matches!(a.modal,Some(Modal::Form(f)) if f.value=="ф"));
}
#[test]
fn control_keys_never_become_password_characters() {
    let mut a = App::new();
    a.form(Flow::Change);
    a.key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL))
        .unwrap();
    assert!(matches!(a.modal,Some(Modal::Form(f)) if f.value.is_empty()));
}
#[test]
fn add_does_not_copy_previous_metadata() {
    let mut a = App::new();
    a.entries.push(Entry {
        name: "old".into(),
        ..Default::default()
    });
    a.records(None);
    a.form(Flow::New("password"));
    assert!(matches!(a.modal,Some(Modal::Form(f)) if f.value.is_empty()));
}
#[test]
fn live_search_does_not_reveal_next_secret() {
    let mut a = App::new();
    for name in ["one", "two"] {
        a.entries.push(Entry {
            name: name.into(),
            ..Default::default()
        });
    }
    a.records(None);
    press(&mut a, KeyCode::Char('r'));
    press(&mut a, KeyCode::Char('/'));
    a.paste("two");
    assert_eq!(a.current().unwrap().name, "two");
    assert!(a.revealed.is_none());
}

#[test]
fn utilities_roundtrip_and_mask_errors() {
    use tools::Tool::*;
    for (enc, dec) in [(Hex, UnHex), (B64, UnB64)] {
        let s = "строка\nsecond";
        assert_eq!(dec.apply(&enc.apply(s).unwrap().secret).unwrap().secret, s);
    }
    assert_eq!(
        Hash.apply("abc").unwrap().secret,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let uuid = Uuid.apply("").unwrap().secret;
    assert_eq!(uuid.len(), 36);
    assert_eq!(&uuid[14..15], "4");
    assert!("89ab".contains(&uuid[19..20]));
    let s = r#"{"a":1}"#;
    assert_eq!(
        Compact
            .apply(&Json.apply(s).unwrap().secret)
            .unwrap()
            .secret,
        s
    );
    assert!(!Json
        .apply("private-value")
        .unwrap_err()
        .to_string()
        .contains("private-value"));
    assert!(UnHex.apply("1b5b").is_err());
}
#[test]
fn templates_are_distinct_and_never_search_secret_bodies() {
    let mut kinds = std::collections::HashSet::new();
    for t in catalog::TEMPLATES {
        assert!(kinds.insert(t.kind));
        assert!(catalog::GROUPS.contains(&t.group));
        let mut a = App::new();
        a.form(Flow::New(t.kind));
        a.paste("Test");
        press(&mut a, KeyCode::Enter);
        assert!(
            matches!(a.modal,Some(Modal::Form(ref f)) if f.hidden()&&f.title().contains(t.secret))
        );
        let e = Entry {
            kind: t.kind.to_string(),
            secret: "marker-private".into(),
            fields: vec![(t.fields[0].into(), "marker-public".into())],
            ..Default::default()
        };
        assert!(catalog::matches(&e, "marker-public"));
        assert!(!catalog::matches(&e, "marker-private"));
    }
}
#[test]
fn storage_categories_and_shortcuts() {
    let mut app = App::new();
    let menu = app.items();
    for title in ["Категории", "Избранное", "Утилиты разработчика"]
    {
        assert!(menu.iter().any(|(name, _)| name == title), "{title}");
    }
    press(&mut app, KeyCode::Char('a'));
    assert!(app
        .items()
        .iter()
        .any(|(title, _)| title.contains("Разработка")));
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('/'));
    assert!(matches!(app.modal, Some(Modal::Search(_))));
}
#[test]
fn picker_lists_even_a_single_vault_before_creation() {
    let mut app = App::new();
    app.page = Page::Welcome;
    app.vaults = vec!["team".into()];
    let menu = app.items();
    assert!(matches!(&menu[0].1, Action::Switch(name) if name == "team"));
    assert!(matches!(menu[1].1, Action::Start(Flow::Create(Job::Open))));
    assert_eq!(menu.len(), 2);
    for key in [KeyCode::Char('V'), KeyCode::Char('?'), KeyCode::Tab] {
        press(&mut app, key);
        assert_eq!(app.page, Page::Welcome);
        assert!(app.modal.is_none());
    }
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let buffer = term.backend().buffer();
    let row = buffer
        .content
        .chunks(80)
        .find_map(|cells| {
            let line: String = cells.iter().map(|cell| cell.symbol()).collect();
            line.contains("Выберите хранилище").then_some(line)
        })
        .unwrap();
    assert!(row.starts_with("          "));
}

#[test]
fn panels_do_not_depend_on_vertical_glyphs_or_bleed_through_forms() {
    use ratatui::{backend::TestBackend, Terminal};
    for (width, height) in [(48, 15), (80, 24), (120, 32)] {
        let mut app = App::new();
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        for form in [false, true] {
            if form {
                app.form(Flow::New("password"));
            }
            term.draw(|f| app.draw(f)).unwrap();
            let buffer = term.backend().buffer();
            let text: String = buffer.content.iter().map(|cell| cell.symbol()).collect();
            assert!(!text.contains(['│', '┃', '║']));
            assert_eq!(text.contains("Мои записи"), !form);
            assert_eq!(text.contains("Имя записи"), form);
        }
    }
}
