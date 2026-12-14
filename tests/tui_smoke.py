"""Run after cargo build --release. Requires tmux, never uses real vaults."""
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

socket = 'bb-test-' + secrets.token_hex(6)
exe = Path('target/release/blackbox').resolve()


def tm(*args):
    return subprocess.check_output(['tmux', '-L', socket, *args], text=True)


def expect(text, *keys):
    if keys:
        tm('send-keys', *keys)
    for _ in range(80):
        time.sleep(.075)
        if text in tm('capture-pane', '-p'):
            return
    raise AssertionError('Missing screen: ' + text)  # never print secret screens


with tempfile.TemporaryDirectory() as home:
    os.environ['BLACKBOX_HOME'] = home
    os.environ['BLACKBOX_VAULT'] = 'demo'
    for key in ('BLACKBOX_MASTER', 'BLACKBOX_HINT'):
        os.environ.pop(key, None)
    tm('new-session', '-d', '-x', '80', '-y', '24', str(exe))
    try:
        expect('Выберите хранилище')
        start = tm('capture-pane', '-p')
        assert 'Продолжить без' not in start and 'Детали' not in start
        assert 'Мои записи' not in start and 'Создать хранилище' in start
        expect('Имя хранилища', 'Enter')
        expect('Новый мастер-пароль', 'Enter')
        expect('8 символов', 'язык', 'Enter')
        expect('Повторите', 'test-only-123', 'Enter')
        expect('не совпадают', 'test-only-321', 'Enter')
        expect('Подсказка', 'test-only-123', 'Enter', 'test-only-123', 'Enter')
        expect('Я записал', 'Enter')
        expect('Я записал', 'Escape')
        expect('Мои записи', 'Space', 'Enter')
        expect('Сгенерировать', *(['Down'] * 5), 'Enter')
        expect('Сохранить', 'Enter')
        expect('Имя записи', 'C-s')
        expect('Комментарий', 'Example', 'Enter', 'Enter', 'Enter')
        expect('Example', 'Enter')
        expect('Заблокировано', 'C-l')
        expect('Мастер-пароль', 'Enter')
        expect('Ошибка', 'wrong-test', 'Enter')
        assert 'Мои записи' not in tm('capture-pane', '-p')
        expect('Мои записи', 'test-only-123', 'Enter')
        expect('Example', 'Enter')
        expect('Имя записи', 'e')
        expect('Сохранено: Renamed', *(['BSpace'] * 7), 'Renamed', 'Enter', 'Enter', 'Enter', 'Enter', 'Enter')
        expect('Удалить', 'DC')
        expect('Renamed', 'Enter')
        expect('Поиск', '/')
        expect('Нет совпадений', 'absent')
        expect('Renamed', 'Escape')
        expect('Копия:', 'b')
        expect('Управление', 'V')
        expect('Имя хранилища', 'Down', 'Enter')
        expect('уже существует', 'demo', 'Enter')
        expect('Управление', 'Escape')
        expect('Резервные копии', 'Down', 'Down', 'Down', 'Down', 'Down', 'Enter')
        expect('Имя хранилища', 'Down', 'Enter')
        expect('Мастер-пароль', 'restored', 'Enter')
        expect('Открыта новая копия', 'test-only-123', 'Enter')
        expect('Renamed')
        expect('Удалить', 'DC')
        expect('Запись удалена', 'Right', 'Enter')
        expect('Управление', 'V')
        expect('Мастер-пароль', 'Enter')
        expect('Мои записи', 'test-only-123', 'Enter')
        expect('Renamed', 'Enter')
        assert (Path(home) / 'vaults/demo.blk').is_file()
        tm('respawn-pane', '-k', str(exe))
        expect('Выберите хранилище')
        start = tm('capture-pane', '-p')
        assert 'demo' in start and 'restored' in start and 'Создать хранилище' in start
        assert 'Мастер-пароль' not in start and 'Renamed' not in start
        expect('Мастер-пароль', 'Down', 'Enter')
        expect('Выберите хранилище', 'Escape')
        expect('Имя хранилища', 'Down', 'Enter')
        expect('Выберите хранилище', 'Escape')
        expect('Мастер-пароль', 'Up', 'Enter')
        expect('Мои записи', 'test-only-123', 'Enter')
        expect('Записей пока нет', 'Enter')
        expect('Разработка', 'a')
        expect('API-ключ или токен', 'Down', 'Enter')
        expect('Имя записи', 'Enter')
        expect('Ключ или токен', 'DemoApi', 'Enter')
        expect('Сервис', 'demo-private-value', 'Enter')
        expect('Сохранено: DemoApi', 'Build', 'Enter', 'Compass', 'Enter', 'stage', 'Enter', 'Enter')
        assert 'demo-private-value' not in tm('capture-pane', '-p')
        expect('Добавлено в избранное', 'f')
        expect('Заблокировано', 'C-l')
        expect('Мастер-пароль', 'Enter')
        expect('Мои записи', 'test-only-123', 'Enter')
        expect('★ DemoApi', 'f')
        expect('Категории', 'Escape')
        expect('Поиск:', '/')
        expect('Нет совпадений', 'demo-private-value')
        expect('DemoApi', 'Escape')
        expect('Категории', 'Escape')
        expect('Разработка', 'Down', 'Down', 'Enter')
        expect('DemoApi', 'Down', 'Enter')
        expect('Разработка', 'Escape')
        expect('Мои записи', 'Escape')
        expect('UUID v4', *(['Down'] * 7), 'Enter')
        expect('Текст для обработки', 'Down', 'Down', 'Enter')
        expect('Сохранить', 'abc', 'Enter')
        expect('YWJj', 'r')
        assert '--vault' not in subprocess.check_output([exe, '--help'], text=True)
        assert subprocess.run([exe, '--vault', 'demo'], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=5).returncode == 2
        print('TUI smoke passed')
    finally:
        tm('kill-server')
