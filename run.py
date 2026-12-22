"""Local classroom server: secure defaults, no defence switches."""
from scamlab import create_app

if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5000, debug=False, ssl_context='adhoc')
