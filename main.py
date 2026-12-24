"""Offline project entry point. No network, decoder or Windows API calls."""
import argparse
import sys
from src.blaugrana.security.policy import DAILY_TIME, GALLERY_URL
from src.blaugrana.security.url_policy import PolicyViolation, validate_gallery_url


def main(argv=None):
    parser = argparse.ArgumentParser(description='BlaugranaAI Phase 0 (offline only)')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('status', help='Show project status')
    validate = sub.add_parser('validate-url', help='Check URL syntax offline')
    validate.add_argument('url')
    args = parser.parse_args(argv)
    if args.command == 'status':
        print('BlaugranaAI | Phase 0 | OFFLINE ONLY')
        print(f'Planned schedule: {DAILY_TIME} local time')
        print(f'Gallery source: {GALLERY_URL}')
        print('Live network: NOT IMPLEMENTED')
        print('Image decoding / ML: NOT IMPLEMENTED')
        print('OS sandbox: NOT IMPLEMENTED')
        print('Wallpaper changes / scheduled task: NOT IMPLEMENTED')
        return 0
    try:
        validate_gallery_url(args.url)
    except PolicyViolation as exc:
        print(f'REJECTED: {exc}', file=sys.stderr)
        return 2
    print('ACCEPTED by offline URL policy only; no connection made.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
