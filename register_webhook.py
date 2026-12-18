"""Sunucudaki Bash konsolunda çalıştırılır; token ekrana basılmaz."""
import os
from pathlib import Path
import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / '.env')
url = input('HTTPS site adresi (https://kullanici.pythonanywhere.com): ').strip().rstrip('/')
if not url.startswith('https://'):
    raise SystemExit('HTTPS adresi gerekli')
try:
    response = requests.post('https://api.telegram.org/bot' + os.environ['TELEGRAM_BOT_TOKEN'] + '/setWebhook',
        json={'url': url + '/telegram', 'secret_token': os.environ['WEBHOOK_SECRET'], 'max_connections': 1, 'allowed_updates': ['message']}, timeout=25)
    if not response.ok or not response.json().get('ok'):
        raise ValueError()
except Exception:
    raise SystemExit('Webhook kaydedilemedi; tokeni, siteyi ve bağlantıyı kontrol edin.') from None
print('Webhook kaydedildi. Telegram botuna /start yazın.')
