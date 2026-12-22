"""The three assessed attacks: identical requests with one defence OFF / ON."""
import io
from pathlib import Path
from unittest.mock import patch

import pytest
from itsdangerous import TimestampSigner
from werkzeug.security import check_password_hash

from scamlab import get_db
from tests.helpers import get, login, post, token, BASE


@pytest.mark.parametrize('enabled', [False, True], ids=['defence-OFF', 'defence-ON'])
def test_csrf_forged_answer(app_factory, enabled):
    app = app_factory(WTF_CSRF_ENABLED=enabled)
    client = app.test_client()
    login(client)
    response = post(client, '/challenges/1', {'verdict': 'scam', 'reason': 'Forged answer from another page'},
                    csrf=False, headers={'Referer': 'https://localhost:5001/forged-form'})
    with app.app_context():
        count = get_db().execute('SELECT COUNT(*) FROM answers').fetchone()[0]
    assert response.status_code == (400 if enabled else 302)
    assert count == (0 if enabled else 1)
    print(f'CSRF {"ON" if enabled else "OFF"}: HTTP {response.status_code}; saved answers={count}')


@pytest.mark.parametrize('enabled', [False, True], ids=['defence-OFF', 'defence-ON'])
def test_upload_path_traversal(app_factory, enabled):
    app = app_factory(SAFE_UPLOAD_ENABLED=enabled)
    client = app.test_client()
    login(client)
    victim = Path(app.config['DATABASE']).parent / 'victim.txt'
    victim.write_text('ORIGINAL', encoding='ascii')
    response = post(client, '/evidence', {'file': (io.BytesIO(b'OVERWRITTEN'), '../victim.txt')})
    assert response.status_code == (400 if enabled else 302)
    assert victim.read_text() == ('ORIGINAL' if enabled else 'OVERWRITTEN')
    with app.app_context():
        count = get_db().execute('SELECT COUNT(*) FROM uploads').fetchone()[0]
    assert count == (0 if enabled else 1)
    print(f'UPLOAD {"ON" if enabled else "OFF"}: HTTP {response.status_code}; victim={victim.read_text()}')


@pytest.mark.parametrize('enabled', [False, True], ids=['defence-OFF', 'defence-ON'])
def test_expired_reset_link(app_factory, enabled):
    app = app_factory(RESET_EXPIRY_ENABLED=enabled)
    client = app.test_client()
    # Freeze only the token signer's clock: no sleeping and no forged signature.
    with patch.object(TimestampSigner, 'get_timestamp', return_value=1000):
        link = app.extensions['reset_serializer'].dumps({'uid': 1, 'version': 0})
    with patch.object(TimestampSigner, 'get_timestamp', return_value=1601):
        response = post(client, '/reset-password', {'token': link, 'password': 'Changed-By-Attacker!2026'})
    with app.app_context():
        password_hash = get_db().execute('SELECT password_hash FROM users WHERE id=1').fetchone()[0]
    changed = check_password_hash(password_hash, 'Changed-By-Attacker!2026')
    assert response.status_code == (400 if enabled else 302)
    assert changed is (not enabled)
    print(f'RESET EXPIRY {"ON" if enabled else "OFF"}: HTTP {response.status_code}; password changed={changed}; token age=601s')


def test_valid_csrf_answer_works(client):
    login(client)
    response = post(client, '/challenges/1', {'verdict': 'scam', 'reason': 'Gift cards are suspicious'})
    assert response.status_code == 302
    assert b'Good catch.' in get(client, response.location).data


def test_wrong_csrf_token_rejected(client):
    login(client)
    response = post(client, '/challenges/1', {'verdict': 'scam', 'reason': 'Valid length', 'csrf_token': 'wrong'}, csrf=False)
    assert response.status_code == 400


@pytest.mark.parametrize('filename,content', [('x.html', b'<h1>bad</h1>'), ('x.txt', b'\x00\x01'),
    ('x.txt', b'x' * 8193), ('C:note.txt', b'bad'), ('x.txt', b'')])
def test_upload_validation(client, filename, content):
    login(client)
    assert post(client, '/evidence', {'file': (io.BytesIO(content), filename)}).status_code == 400


def test_upload_valid_and_private(app, client):
    login(client)
    assert post(client, '/evidence', {'file': (io.BytesIO(b'My invented clues'), 'my notes.txt')}).status_code == 302
    response = get(client, '/evidence/1')
    assert response.data == b'My invented clues'
    assert 'attachment' in response.headers['Content-Disposition']
    with app.app_context():
        row = get_db().execute('SELECT * FROM uploads').fetchone()
        assert row['stored_name'] != row['original_name']
    login(client, 'bob')
    assert get(client, '/evidence/1').status_code == 404
    assert b'my_notes.txt' not in get(client, '/evidence').data


def test_windows_upload_path_cannot_escape(app, client):
    # Werkzeug may strip a legacy Windows client path before our route sees it.
    login(client)
    victim = Path(app.config['DATABASE']).parent / 'victim.txt'
    victim.write_text('ORIGINAL')
    response = post(client, '/evidence', {'file': (io.BytesIO(b'OVERWRITTEN'), '..\\victim.txt')})
    assert response.status_code in (302, 400)
    assert victim.read_text() == 'ORIGINAL'
    if response.status_code == 302:
        with app.app_context():
            stored = get_db().execute('SELECT stored_name FROM uploads').fetchone()[0]
        assert (Path(app.config['UPLOAD_FOLDER']) / stored).resolve().parent == Path(app.config['UPLOAD_FOLDER']).resolve()


def test_reset_valid_single_use_and_session_revocation(app, client):
    login(client)
    copied_session = client.get_cookie('session').value
    link = app.extensions['reset_serializer'].dumps({'uid': 1, 'version': 0})
    assert get(client, '/reset-password?token=' + link).status_code == 200
    data = {'token': link, 'password': 'My-New-Password-2026!'}
    assert post(client, '/reset-password', data).status_code == 302
    assert post(client, '/reset-password', data).status_code == 400
    client.set_cookie('session', copied_session)
    assert get(client, '/history').status_code == 302
    login(client, password='My-New-Password-2026!')


def test_reset_tampering_rejected(app, client):
    link = app.extensions['reset_serializer'].dumps({'uid': 1, 'version': 0})
    assert post(client, '/reset-password', {'token': 'x' + link, 'password': 'New-password-2026!'}).status_code == 400


def test_csrf_all_state_changes(app, client):
    login(client, 'admin')
    for route in ['/register', '/login', '/logout', '/challenges/1', '/admin/challenges',
                  '/admin/challenges/5/publish', '/evidence', '/reset-password']:
        assert post(client, route, csrf=False).status_code == 400, route


def test_expiry_boundary(app, client):
    with patch.object(TimestampSigner, 'get_timestamp', return_value=1000):
        link = app.extensions['reset_serializer'].dumps({'uid': 1, 'version': 0})
    with patch.object(TimestampSigner, 'get_timestamp', return_value=1600):
        assert get(client, '/reset-password?token=' + link).status_code == 200
    with patch.object(TimestampSigner, 'get_timestamp', return_value=1601):
        assert get(client, '/reset-password?token=' + link).status_code == 400
