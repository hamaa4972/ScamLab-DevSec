"""ScamLab: intentionally small, local-only security teaching application."""
from datetime import timedelta
from functools import wraps
from pathlib import Path
import logging
import os
import re
import sqlite3
import secrets

import click
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from flask import send_file


def get_db():
    if 'db' not in g:
        from flask import current_app
        g.db = sqlite3.connect(current_app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


def init_db():
    get_db().executescript(Path(__file__).with_name('schema.sql').read_text())


def seed_db():
    """Invented demo records; CLI only, never a public route."""
    db = get_db()
    for username, role in [('alice', 'student'), ('bob', 'student'), ('admin', 'admin')]:
        db.execute('INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?, ?, ?)',
                   (username, generate_password_hash('Study-Scams-2026!'), role))
    if not db.execute('SELECT id FROM challenges LIMIT 1').fetchone():
        db.executemany('INSERT INTO challenges (title, sender, body, verdict, explanation, published) '
                       'VALUES (?, ?, ?, ?, ?, ?)', [
            ('Your scholarship expires tonight', 'awards@campus-prizes.invalid',
             'You won a scholarship you never applied for. Pay a processing fee in gift cards within 30 minutes. Reply with the codes.',
             'scam', 'An unexpected award, urgency and gift-card payment are warning signs. Verify through a known university contact.', 1),
            ('Library reminder', 'library@university.example',
             'Your borrowed book is due on Friday. Check your account using the library portal you normally use. We do not need your password by email.',
             'legitimate', 'This fictional reminder requests no secrets or payment and directs you to your usual portal. A sender address alone never proves authenticity.', 1),
            ('Your teammate needs a login code', 'teammate@club.example',
             'I lost access to the club account. Please send me the six-digit sign-in code that just arrived on your phone. Keep this between us.',
             'scam', 'A login code grants access. Never share it, even with someone claiming to be a friend. Contact the person through a separate known channel.', 1),
            ('Workshop room change', 'events@university.example',
             'The coding workshop has moved to Room 12. The updated schedule is on the usual student noticeboard. No action or payment is needed.',
             'legitimate', 'In this fictional scenario this is a routine update. Verify independently if anything seems unusual; harmless wording alone is not proof.', 1),
            ('Unreleased practice challenge', 'helpdesk@support.invalid',
             'Send your password to avoid deletion of your account.', 'scam',
             'Real support should not ask for your password.', 0),
        ])
    db.commit()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def create_app(test_config=None):
    root = Path(__file__).resolve().parent.parent
    load_dotenv(root / '.env')
    app = Flask(__name__, instance_path=str(root / 'instance'))
    app.logger.setLevel(logging.INFO)
    app.config.update(
        SECRET_KEY=os.getenv('SECRET_KEY'), FERNET_KEY=os.getenv('FERNET_KEY'),
        DATABASE=str(root / 'instance' / 'scamlab.sqlite'), DEBUG=False,
        SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax', PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),
        SESSION_REFRESH_EACH_REQUEST=False, MAX_CONTENT_LENGTH=16 * 1024,
        RBAC_ENABLED=True, WTF_CSRF_ENABLED=True, RATELIMIT_ENABLED=True,
        SAFE_UPLOAD_ENABLED=True, RESET_EXPIRY_ENABLED=True,
        RESET_MAX_AGE=600, UPLOAD_FOLDER=str(root / 'instance' / 'uploads'),
        RATELIMIT_STORAGE_URI='memory://', RATELIMIT_HEADERS_ENABLED=True,
        TRUSTED_HOSTS=['localhost', '127.0.0.1'],
    )
    if test_config:
        if test_config.get('TESTING') is not True:
            raise ValueError('Configuration overrides are only permitted in tests.')
        app.config.update(test_config)
    # A normal running server cannot disable any of the three defences.
    if not app.testing and (app.debug or not all(app.config[k] for k in
            ('RBAC_ENABLED', 'WTF_CSRF_ENABLED', 'RATELIMIT_ENABLED', 'SESSION_COOKIE_SECURE',
             'SAFE_UPLOAD_ENABLED', 'RESET_EXPIRY_ENABLED'))):
        raise ValueError('Unsafe server configuration.')
    secret = app.config['SECRET_KEY']
    if not secret or len(secret) < 32 or secret.startswith('replace-'):
        raise ValueError('Generate local secrets with python setup_local.py first.')
    cipher = Fernet(app.config['FERNET_KEY'])
    app.extensions['cipher'] = cipher
    serializer = URLSafeTimedSerializer(secret, salt='scamlab-password-reset-v1')
    app.extensions['reset_serializer'] = serializer
    Path(app.instance_path).mkdir(exist_ok=True)
    # Extension logs may contain request values; use only our structured events.
    logging.getLogger('flask_wtf.csrf').disabled = True
    logging.getLogger('flask-limiter').disabled = True
    # The dev access logger includes raw URLs. Do not persist them.
    logging.getLogger('werkzeug').disabled = True
    CSRFProtect(app)
    limiter = Limiter(get_remote_address, app=app, storage_uri='memory://')
    dummy_hash = generate_password_hash('not-a-real-account-password')

    @app.teardown_appcontext
    def close_db(_error):
        db = g.pop('db', None)
        if db is not None:
            db.close()

    @app.before_request
    def load_user():
        g.user = None
        if session.get('user_id'):
            user = get_db().execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
            if user and session.get('version') == user['session_version']:
                g.user = user
            else:
                session.clear()

    @app.after_request
    def security_headers(response):
        response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self'; script-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'"
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        # Flask-WTF requires a same-origin Referer on HTTPS form submissions.
        # Preserve it within this app while suppressing it for other origins.
        response.headers['Referrer-Policy'] = 'same-origin'
        response.headers['Cache-Control'] = 'no-store'
        return response

    @app.errorhandler(Exception)
    def safe_error(error):
        code = error.code if isinstance(error, HTTPException) else 500
        # No request bodies, URLs, exceptions, passwords or decrypted notes.
        app.logger.warning('request_rejected status=%s', code)
        message = {400: 'The form could not be accepted. Reload the page and check your inputs.',
                   403: 'You do not have permission to do that.', 404: 'That item is not available.',
                   405: 'That action requires a different request method.',
                   413: 'That request is too large.',
                   429: 'Too many login attempts. Please wait one minute.'}.get(code, 'Something went wrong. Please try again later.')
        response = app.make_response((render_template('error.html', code=code, message=message), code))
        if code == 429:
            response.headers['Retry-After'] = '60'
        return response

    def admin_required():
        if app.config['RBAC_ENABLED'] and g.user['role'] != 'admin':
            abort(403)

    def text_field(name, minimum, maximum):
        value = request.form.get(name, '').strip()
        # Explicit character allowlist for this English-language classroom app.
        if not minimum <= len(value) <= maximum or any(
                not (32 <= ord(char) <= 126 or char in '\n\r\t') for char in value):
            abort(400)
        return value

    def verdict_field():
        verdict = request.form.get('verdict')
        if verdict not in ('scam', 'legitimate'):
            abort(400)
        return verdict

    @app.get('/')
    def home():
        return render_template('home.html')

    @app.route('/register', methods=['GET', 'POST'])
    @limiter.limit('10 per minute', methods=['POST'])
    def register():
        if request.method == 'POST':
            username = request.form.get('username', '').strip().lower()
            password = request.form.get('password', '')
            if not re.fullmatch(r'[a-z][a-z0-9_]{2,23}', username) or not (
                    15 <= len(password) <= 128 and all(32 <= ord(c) <= 126 for c in password)):
                abort(400)
            try:
                get_db().execute('INSERT INTO users (username, password_hash) VALUES (?, ?)',
                                 (username, generate_password_hash(password)))
                get_db().commit()
            except sqlite3.IntegrityError:
                flash('That username is unavailable. Choose another.')
                return render_template('auth.html', mode='register'), 409
            flash('Account created. You can now sign in.')
            return redirect(url_for('login'))
        return render_template('auth.html', mode='register')

    @app.route('/login', methods=['GET', 'POST'])
    @limiter.limit('5 per minute', methods=['POST'])
    def login():
        if request.method == 'POST':
            username = request.form.get('username', '').strip().lower()
            password = request.form.get('password', '')
            if not re.fullmatch(r'[a-z][a-z0-9_]{2,23}', username) or not 1 <= len(password) <= 128:
                abort(400)
            user = get_db().execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
            valid = check_password_hash(user['password_hash'] if user else dummy_hash, password)
            if not user or not valid:
                app.logger.info('login_failed')
                flash('Invalid username or password.')
                return render_template('auth.html', mode='login'), 401
            session.clear()
            session.permanent = True
            session['user_id'] = user['id']
            session['version'] = user['session_version']
            return redirect(url_for('challenges'))
        return render_template('auth.html', mode='login')

    @app.post('/logout')
    @login_required
    def logout():
        # Revokes copied cookies too, including other sessions for this user.
        get_db().execute('UPDATE users SET session_version = session_version + 1 WHERE id = ?', (g.user['id'],))
        get_db().commit()
        session.clear()
        return redirect(url_for('home'))

    @app.get('/challenges')
    @login_required
    def challenges():
        rows = get_db().execute('SELECT c.id, c.title, c.sender, a.correct FROM challenges c '
                               'LEFT JOIN answers a ON a.challenge_id=c.id AND a.user_id=? '
                               'WHERE c.published=1 ORDER BY c.id', (g.user['id'],)).fetchall()
        return render_template('challenges.html', challenges=rows)

    @app.route('/challenges/<int:challenge_id>', methods=['GET', 'POST'])
    @login_required
    def challenge(challenge_id):
        db = get_db()
        item = db.execute('SELECT * FROM challenges WHERE id=? AND published=1', (challenge_id,)).fetchone()
        if not item:
            abort(404)
        existing = db.execute('SELECT id FROM answers WHERE user_id=? AND challenge_id=?',
                              (g.user['id'], challenge_id)).fetchone()
        if existing:
            return redirect(url_for('answer', answer_id=existing['id']))
        if request.method == 'POST':
            verdict = verdict_field()
            reason = text_field('reason', 3, 500)
            try:
                cursor = db.execute('INSERT INTO answers (user_id, challenge_id, verdict, correct, reason_ciphertext) '
                                    'VALUES (?, ?, ?, ?, ?)', (g.user['id'], challenge_id, verdict,
                                    int(verdict == item['verdict']), cipher.encrypt(reason.encode()).decode()))
                db.commit()
            except sqlite3.IntegrityError:
                abort(409)
            return redirect(url_for('answer', answer_id=cursor.lastrowid))
        # Never pass the correct answer or explanation to the unsolved template.
        public_item = {key: item[key] for key in ('id', 'title', 'sender', 'body')}
        return render_template('challenge.html', item=public_item)

    @app.get('/history')
    @login_required
    def history():
        rows = get_db().execute('SELECT a.id, a.correct, a.created_at, c.title FROM answers a '
                               'JOIN challenges c ON c.id=a.challenge_id WHERE a.user_id=? ORDER BY a.id DESC',
                               (g.user['id'],)).fetchall()
        return render_template('history.html', answers=rows, score=sum(row['correct'] for row in rows))

    @app.get('/answers/<int:answer_id>')
    @login_required
    def answer(answer_id):
        item = get_db().execute('SELECT a.*, c.title, c.explanation, c.verdict AS expected FROM answers a '
                               'JOIN challenges c ON c.id=a.challenge_id WHERE a.id=? AND a.user_id=?',
                               (answer_id, g.user['id'])).fetchone()
        if not item:
            abort(404)
        reason = cipher.decrypt(item['reason_ciphertext'].encode()).decode()
        return render_template('answer.html', item=item, reason=reason)

    @app.route('/admin/challenges', methods=['GET', 'POST'])
    @login_required
    def admin_challenges():
        admin_required()
        if request.method == 'POST':
            title, sender = text_field('title', 3, 80), text_field('sender', 3, 100)
            body, explanation = text_field('body', 10, 2000), text_field('explanation', 10, 1000)
            verdict = verdict_field()
            get_db().execute('INSERT INTO challenges (title, sender, body, verdict, explanation) VALUES (?, ?, ?, ?, ?)',
                             (title, sender, body, verdict, explanation))
            get_db().commit()
            flash('Draft saved. Review it before publishing.')
            return redirect(url_for('admin_challenges'))
        rows = get_db().execute('SELECT id, title, published FROM challenges ORDER BY id DESC').fetchall()
        return render_template('admin.html', challenges=rows)

    @app.post('/admin/challenges/<int:challenge_id>/publish')
    @login_required
    def publish(challenge_id):
        admin_required()
        cursor = get_db().execute('UPDATE challenges SET published=1 WHERE id=?', (challenge_id,))
        if cursor.rowcount != 1:
            abort(404)
        get_db().commit()
        app.logger.info('challenge_published actor_id=%s challenge_id=%s', g.user['id'], challenge_id)
        return redirect(url_for('admin_challenges'))

    @app.route('/evidence', methods=['GET', 'POST'])
    @login_required
    def evidence():
        """Private plain-text practice notes; no uploaded content is executed."""
        if request.method == 'POST':
            uploaded = request.files.get('file')
            if not uploaded or not uploaded.filename:
                abort(400)
            folder = Path(app.config['UPLOAD_FOLDER'])
            folder.mkdir(parents=True, exist_ok=True)
            filename = uploaded.filename
            content = uploaded.read(8193)
            if app.config['SAFE_UPLOAD_ENABLED']:
                # Reject traversal rather than merely hiding it in a renamed file.
                clean = secure_filename(filename)
                if ('/' in filename or '\\' in filename or ':' in filename or
                        not clean or not clean.lower().endswith('.txt') or len(clean) > 100):
                    abort(400)
                if not 1 <= len(content) <= 8192:
                    abort(400)
                if any(byte not in (9, 10, 13) and not 32 <= byte <= 126 for byte in content):
                    abort(400)
                filename = clean
                stored_name = secrets.token_hex(16) + '.txt'
            else:
                # Deliberately unsafe branch used ONLY by isolated test clients.
                stored_name = filename
            target = folder / stored_name
            target.write_bytes(content)
            get_db().execute('INSERT INTO uploads (user_id, original_name, stored_name) VALUES (?, ?, ?)',
                             (g.user['id'], filename, stored_name))
            get_db().commit()
            flash('Private practice note uploaded.')
            return redirect(url_for('evidence'))
        files = get_db().execute('SELECT id, original_name FROM uploads WHERE user_id=? ORDER BY id DESC',
                                 (g.user['id'],)).fetchall()
        return render_template('evidence.html', files=files)

    @app.get('/evidence/<int:file_id>')
    @login_required
    def download(file_id):
        item = get_db().execute('SELECT * FROM uploads WHERE id=? AND user_id=?', (file_id, g.user['id'])).fetchone()
        if not item:
            abort(404)
        folder = Path(app.config['UPLOAD_FOLDER']).resolve()
        target = (folder / item['stored_name']).resolve()
        if target.parent != folder or not target.is_file():
            abort(404)
        return send_file(target, as_attachment=True, download_name=item['original_name'], mimetype='text/plain')

    @app.route('/reset-password', methods=['GET', 'POST'])
    @limiter.limit('5 per minute', methods=['POST'])
    def reset_password():
        token = request.form.get('token', '') if request.method == 'POST' else request.args.get('token', '')
        try:
            payload = serializer.loads(token, max_age=app.config['RESET_MAX_AGE']
                                       if app.config['RESET_EXPIRY_ENABLED'] else None)
            if not isinstance(payload, dict) or type(payload.get('uid')) is not int or type(payload.get('version')) is not int:
                abort(400)
            user = get_db().execute('SELECT * FROM users WHERE id=? AND session_version=?',
                                    (payload['uid'], payload['version'])).fetchone()
            if not user:
                abort(400)
        except (SignatureExpired, BadSignature):
            abort(400)
        if request.method == 'POST':
            password = request.form.get('password', '')
            if not (15 <= len(password) <= 128 and all(32 <= ord(c) <= 126 for c in password)):
                abort(400)
            # Version in WHERE prevents concurrent replays of the same token.
            cursor = get_db().execute('UPDATE users SET password_hash=?, session_version=session_version+1 '
                                     'WHERE id=? AND session_version=?',
                                     (generate_password_hash(password), user['id'], payload['version']))
            get_db().commit()
            if cursor.rowcount != 1:
                abort(400)
            session.clear()
            flash('Password changed. Sign in again; existing sessions were revoked.')
            return redirect(url_for('login'))
        return render_template('reset.html', token=token)

    @app.cli.command('reset-link')
    @click.argument('username')
    def reset_link(username):
        """Local stand-in for trusted email delivery; operator verifies identity."""
        user = get_db().execute('SELECT id, session_version FROM users WHERE username=?', (username,)).fetchone()
        if not user:
            raise click.ClickException('Unknown local account.')
        token = serializer.dumps({'uid': user['id'], 'version': user['session_version']})
        click.echo('LOCAL DEMO ONLY: deliver privately after verifying the account owner.')
        click.echo(f'https://127.0.0.1:5000/reset-password?token={token}')

    @app.cli.command('init-db')
    def init_command():
        init_db()
        click.echo('Database tables ready (existing data preserved).')

    @app.cli.command('seed-demo')
    def seed_command():
        init_db()
        seed_db()
        click.echo('Invented demo users and challenges ready. See README for credentials.')

    return app
