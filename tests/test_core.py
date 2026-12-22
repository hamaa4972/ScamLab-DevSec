import logging
from pathlib import Path
from unittest.mock import patch

import pytest
from werkzeug.security import check_password_hash

from scamlab import create_app, get_db
from tests.helpers import get, login, post, PASSWORD, BASE


def test_registration_cannot_choose_admin(app, client):
    data = {'username': 'new_student', 'password': 'Brand-New-Password!', 'role': 'admin'}
    assert post(client, '/register', data).status_code == 302
    with app.app_context():
        row = get_db().execute('SELECT * FROM users WHERE username=?', ('new_student',)).fetchone()
        assert row['role'] == 'student'
        assert row['password_hash'] != data['password']
        assert check_password_hash(row['password_hash'], data['password'])
    login(client, 'new_student', data['password'])
    assert get(client, '/admin/challenges').status_code == 403


def test_rbac_and_admin_publish(app, client, caplog):
    login(client)
    assert get(client, '/admin/challenges').status_code == 403
    assert post(client, '/admin/challenges/5/publish').status_code == 403
    assert get(client, '/challenges/5').status_code == 404
    login(client, 'admin')
    assert post(client, '/admin/challenges/5/publish').status_code == 302
    assert 'challenge_published actor_id=3 challenge_id=5' in caplog.text
    assert get(client, '/challenges/5').status_code == 200
    assert post(client, '/admin/challenges', {'title':'New draft', 'sender':'demo@campus.example',
        'body':'This is a fictional message.', 'verdict':'legitimate', 'explanation':'No secrets are requested.'}).status_code == 302


def test_ownership_encryption_and_duplicate_answer(app, client):
    login(client)
    reason = 'PRIVATE reason with a unique marker 89372'
    response = post(client, '/challenges/1', {'verdict':'scam', 'reason':reason})
    assert response.status_code == 302
    assert reason.encode() in get(client, '/answers/1').data
    with app.app_context():
        row = get_db().execute('SELECT * FROM answers').fetchone()
        assert reason not in row['reason_ciphertext']
        assert app.extensions['cipher'].decrypt(row['reason_ciphertext'].encode()).decode() == reason
    assert reason.encode() not in Path(app.config['DATABASE']).read_bytes()
    assert post(client, '/challenges/1', {'verdict':'legitimate', 'reason':'Try to change score'}).status_code == 302
    with app.app_context():
        assert get_db().execute('SELECT COUNT(*) FROM answers').fetchone()[0] == 1
    login(client, 'bob')
    assert get(client, '/answers/1').status_code == 404
    assert b'Your scholarship expires tonight' not in get(client, '/history').data
    # Admin roles also do not grant access to a student's private answers.
    login(client, 'admin')
    assert get(client, '/answers/1').status_code == 404


def test_logout_revokes_replayed_cookie(client):
    response = login(client)
    assert all(flag in response.headers['Set-Cookie'] for flag in ['Secure', 'HttpOnly', 'SameSite=Lax'])
    copied = client.get_cookie('session').value
    assert get(client, '/logout').status_code == 405
    assert post(client, '/logout').status_code == 302
    client.set_cookie('session', copied)
    assert get(client, '/history').status_code == 302


def test_cookie_tampering(client):
    login(client)
    cookie = client.get_cookie('session').value
    client.set_cookie('session', 'x' + cookie)
    assert get(client, '/history').status_code == 302


def test_browser_referrer_policy_allows_secure_login(client):
    import re
    page = get(client, '/login')
    # Catch the integration bug that manual Referer headers in helpers masked:
    # no-referrer prevents real browsers satisfying Flask-WTF's HTTPS check.
    assert page.headers['Referrer-Policy'] == 'same-origin'
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
    data = {'username': 'alice', 'password': PASSWORD, 'csrf_token': csrf}
    assert client.post('/login', base_url=BASE, data=data).status_code == 400
    response = client.post('/login', base_url=BASE, data=data, headers={'Referer': BASE + '/login'})
    assert response.status_code == 302
    assert get(client, '/challenges').status_code == 200


def test_session_expires_after_twenty_minutes(client):
    from itsdangerous import TimestampSigner
    with patch.object(TimestampSigner, 'get_timestamp', return_value=1000):
        login(client)
    with patch.object(TimestampSigner, 'get_timestamp', return_value=2201):
        assert get(client, '/history').status_code == 302


def test_login_rate_limit(client):
    codes = [post(client, '/login', {'username':'alice','password':'incorrect'}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_sql_injection_is_data_and_output_is_escaped(app, client):
    assert post(client, '/login', {'username':"' OR '1'='1", 'password':'wrong'}).status_code == 400
    login(client)
    payload = "<script>alert(1)</script>'; DROP TABLE users;--"
    response = post(client, '/challenges/1', {'verdict':'scam','reason':payload})
    page = get(client, response.location).data
    assert b'<script>' not in page
    assert b'&lt;script&gt;' in page
    with app.app_context():
        assert get_db().execute('SELECT COUNT(*) FROM users').fetchone()[0] == 3
        saved = get_db().execute('SELECT reason_ciphertext FROM answers').fetchone()[0]
        assert app.extensions['cipher'].decrypt(saved.encode()).decode() == payload


@pytest.mark.parametrize('data', [{'verdict':'admin','reason':'Valid reason'}, {'verdict':'scam','reason':'x'},
    {'verdict':'scam','reason':'x'*501}, {'verdict':'scam','reason':'\x00bad'}])
def test_server_validation(client, data):
    login(client)
    assert post(client, '/challenges/1', data).status_code == 400


def test_no_answer_leak_before_submission(app, client):
    login(client)
    with app.app_context():
        explanation = get_db().execute('SELECT explanation FROM challenges WHERE id=1').fetchone()[0]
    assert explanation.encode() not in get(client, '/challenges/1').data


def test_safe_errors_headers_and_logs(app, client, caplog):
    login(client)
    with caplog.at_level(logging.WARNING):
        with patch('scamlab.get_db', side_effect=RuntimeError('SECRET-MARKER-DO-NOT-LOG')):
            response = get(client, '/history')
    assert response.status_code == 500
    assert b'Traceback' not in response.data
    assert b'SECRET-MARKER' not in response.data
    assert 'SECRET-MARKER' not in caplog.text
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert "script-src 'none'" in response.headers['Content-Security-Policy']
    assert response.headers['Cache-Control'] == 'no-store'
    assert get(client, '/does-not-exist').status_code == 404


def test_runtime_overrides_refused():
    with pytest.raises(ValueError, match='only permitted in tests'):
        create_app({'RBAC_ENABLED':False})


def test_normal_config_secure(app):
    assert not app.debug
    for setting in ['RBAC_ENABLED','WTF_CSRF_ENABLED','RATELIMIT_ENABLED','SAFE_UPLOAD_ENABLED',
                    'RESET_EXPIRY_ENABLED','SESSION_COOKIE_SECURE','SESSION_COOKIE_HTTPONLY']:
        assert app.config[setting] is True


def test_oversized_body_rejected(client):
    login(client)
    assert post(client, '/challenges/1', {'reason':'x'*17000,'verdict':'scam'}).status_code == 413
