"""Start the same Flask app inside Docker and Kubernetes."""
from scamlab import create_app, init_db, seed_db


def prepare_app():
    app = create_app()
    with app.app_context():
        init_db()
        seed_db()
    return app


if __name__ == "__main__":
    prepare_app().run(host="0.0.0.0", port=5000, debug=False, ssl_context="adhoc")
