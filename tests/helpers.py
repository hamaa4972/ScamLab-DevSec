"""Real form submissions through Flask's local test client (no network)."""
import re

BASE = 'https://localhost'
PASSWORD = 'Study-Scams-2026!'


def get(client, path, **kwargs):
    return client.get(path, base_url=BASE, **kwargs)


def token(client, path='/login'):
    response = get(client, path)
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))
    assert match, f'No CSRF token on {path}: HTTP {response.status_code}'
    return match.group(1)


def post(client, path, data=None, *, csrf=True, token_page='/login', **kwargs):
    payload = dict(data or {})
    if csrf:
        payload['csrf_token'] = token(client, token_page)
    headers = kwargs.pop('headers', {'Referer': BASE + token_page})
    return client.post(path, data=payload, base_url=BASE, headers=headers, **kwargs)


def login(client, username='alice', password=PASSWORD):
    response = post(client, '/login', {'username': username, 'password': password})
    assert response.status_code == 302, response.status_code
    return response
