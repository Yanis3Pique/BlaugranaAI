"""Phase 0 policy. These limits are requirements, not runtime isolation."""
from dataclasses import dataclass

GALLERY_HOST = 'www.fcbarcelona.com'
GALLERY_ROOT = '/en/football/first-team/photos'
GALLERY_URL = f'https://{GALLERY_HOST}{GALLERY_ROOT}'

@dataclass(frozen=True, slots=True)
class Limits:
    max_url_chars: int = 2048
    max_html_bytes: int = 2 * 1024 * 1024
    max_image_bytes: int = 20 * 1024 * 1024
    max_pixels: int = 40_000_000
    max_run_seconds: int = 600
    max_requests_per_run: int = 100
    max_total_download_bytes: int = 200 * 1024 * 1024
    max_redirects: int = 0

LIMITS = Limits()
DAILY_TIME = '08:00'
LIVE_NETWORK_ENABLED = False
WALLPAPER_ENABLED = False
