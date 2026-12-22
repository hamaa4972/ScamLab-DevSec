import pytest
from cryptography.fernet import Fernet
from scamlab import create_app, init_db, seed_db


@pytest.fixture
def app_factory(tmp_path):
    counter = 0

    def build(**overrides):
        nonlocal counter
        folder = tmp_path / str(counter)
        folder.mkdir()
        counter += 1
        config = dict(TESTING=True, SECRET_KEY='test-only-secret-' * 4,
                      FERNET_KEY=Fernet.generate_key(), DATABASE=str(folder / 'test.sqlite'),
                      UPLOAD_FOLDER=str(folder / 'uploads'))
        config.update(overrides)
        app = create_app(config)
        with app.app_context():
            init_db()
            seed_db()
        return app

    return build


@pytest.fixture
def app(app_factory):
    return app_factory()


@pytest.fixture
def client(app):
    return app.test_client()
