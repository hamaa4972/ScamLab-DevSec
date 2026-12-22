from cryptography.fernet import Fernet

import container
from scamlab import create_app, get_db


def test_container_start_initializes_and_preserves_database(tmp_path, monkeypatch):
    database = tmp_path / 'container.sqlite'
    config = dict(TESTING=True, SECRET_KEY='test-only-secret-' * 4,
                  FERNET_KEY=Fernet.generate_key(), DATABASE=str(database))
    # Use a temporary database while exercising the real startup function.
    monkeypatch.setattr(container, 'create_app', lambda: create_app(config))
    assert not database.exists()

    first_app = container.prepare_app()
    assert database.exists()
    with first_app.app_context():
        db = get_db()
        assert db.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 3
        challenge_count = db.execute('SELECT COUNT(*) FROM challenges').fetchone()[0]
        assert challenge_count > 0
        db.execute("UPDATE challenges SET title = 'Saved practice title' WHERE id = 1")
        db.commit()

    second_app = container.prepare_app()
    with second_app.app_context():
        db = get_db()
        assert db.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 3
        assert db.execute('SELECT COUNT(*) FROM challenges').fetchone()[0] == challenge_count
        assert db.execute('SELECT title FROM challenges WHERE id = 1').fetchone()[0] == 'Saved practice title'
