"""Generate local keys once. Never overwrites an existing .env."""
from pathlib import Path
import secrets
from cryptography.fernet import Fernet

if __name__ == "__main__":
    target = Path(__file__).resolve().parent / '.env'
    try:
        with target.open('x', encoding='utf-8') as stream:
            stream.write(f'SECRET_KEY={secrets.token_hex(32)}\n')
            stream.write(f'FERNET_KEY={Fernet.generate_key().decode()}\n')
        print('Created .env. Keep it private and keep it with your local database.')
    except FileExistsError:
        print('.env already exists; left unchanged.')
