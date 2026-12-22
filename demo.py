"""Live OFF/ON demos, entirely inside disposable local Flask test apps."""
import argparse
import subprocess
import sys
from pathlib import Path

DEMOS = [
    ('CSRF: forge a logged-in student answer without a token', 'test_csrf_forged_answer'),
    ('UPLOAD: overwrite a temporary file using ../victim.txt', 'test_upload_path_traversal'),
    ('RESET: reuse a genuinely signed link after 601 seconds', 'test_expired_reset_link'),
]

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--step', action='store_true', help='Pause before each concept for the presentation')
    args = parser.parse_args()
    print('ScamLab security lab: temporary data only; no exposed vulnerable server.', flush=True)
    for title, test in DEMOS:
        print('\n' + title, flush=True)
        if args.step:
            input('Explain the attack, then press Enter for OFF and ON... ')
        result = subprocess.run([sys.executable, '-m', 'pytest', '-q', '-s',
                                 f'tests/test_new_concepts.py::{test}'], cwd=Path(__file__).resolve().parent)
        if result.returncode:
            sys.exit(result.returncode)
    print('\nAll three attacks succeeded OFF and were blocked ON.', flush=True)
