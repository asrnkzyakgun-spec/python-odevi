import hmac
import os
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import requests
from dotenv import load_dotenv
from flask import Flask, abort, request

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
import siber_bot as bot

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 65536
HELP = '/rapor → son 3 gün\n/rapor 18.12.2026 → belirtilen gün\n/yardim → yardım'


def send(text):
    for i in range(0, len(text), 3500):
        result = requests.post('https://api.telegram.org/bot' + os.environ['TELEGRAM_BOT_TOKEN'] + '/sendMessage',
            json={'chat_id': os.environ['TELEGRAM_CHAT_ID'], 'text': text[i:i+3500]}, timeout=15)
        if not result.ok or not result.json().get('ok'):
            raise RuntimeError('Mesaj gönderilemedi')


def date_range(text):
    parts = text.split()
    if not parts:
        raise ValueError()
    command = parts[0].split('@')[0].lower()
    if command == '/rapor' and len(parts) == 1:
        end = datetime.now(timezone.utc).replace(tzinfo=None)
        return end - timedelta(days=3), end
    if len(parts) == 1:
        value = parts[0]
    elif len(parts) == 2 and command == '/rapor':
        value = parts[1]
    else:
        raise ValueError()
    start = datetime.strptime(value, '%d.%m.%Y')
    if start > datetime.now(timezone.utc).replace(tzinfo=None):
        raise ValueError()
    return start, start + timedelta(days=1, seconds=-1)


@app.get('/')
def health():
    return {'ok': True}


@app.post('/telegram')
def telegram():
    secret = os.environ.get('WEBHOOK_SECRET', '')
    if not secret or not hmac.compare_digest(request.headers.get('X-Telegram-Bot-Api-Secret-Token', ''), secret):
        abort(403)
    update = request.get_json(silent=True) or {}
    message = update.get('message', {})
    chat = message.get('chat', {})
    if chat.get('type') != 'private' or str(chat.get('id')) != os.environ.get('TELEGRAM_CHAT_ID'):
        return {'ok': True}
    text = message.get('text')
    uid = update.get('update_id')
    if not isinstance(text, str) or not isinstance(uid, int):
        return {'ok': True}
    with sqlite3.connect(ROOT / 'updates.sqlite3', timeout=10) as db:
        db.execute('CREATE TABLE IF NOT EXISTS updates (id INTEGER PRIMARY KEY, created REAL)')
        db.execute("DELETE FROM updates WHERE created < strftime('%s','now') - 604800")
        try:
            db.execute("INSERT INTO updates VALUES (?, strftime('%s','now'))", (uid,))
        except sqlite3.IntegrityError:
            return {'ok': True}
    # Kalıcı tekrar kaydı: aynı bildirim tekrar rapor üretmez. Başarısızsa yeni komut gönderilir.
    try:
        if text.strip().split('@')[0] in ('/start', '/help', '/yardim'):
            send(HELP)
            return {'ok': True}
        try:
            start, end = date_range(text[:200])
        except ValueError:
            send('Geçerli tarih yaz: /rapor 18.12.2026\n' + HELP)
            return {'ok': True}
        send('Rapor hazırlanıyor. Birkaç dakika sürebilir.')
        df = bot.dataframe_olustur(bot.zafiyet_cek(start, end))
        if df.empty:
            send('Bu tarih için skoru bulunan kayıt yok.')
            return {'ok': True}
        critical = bot.kritik_filtrele(df)
        if critical.empty:
            send('Bu tarih için skoru 7 ve üzeri kayıt yok.')
            return {'ok': True}
        label = start.strftime('%d.%m.%Y') + ' - ' + end.strftime('%d.%m.%Y')
        report = bot.llm_analiz(bot.prompt_hazirla(critical))
        with tempfile.TemporaryDirectory() as folder:
            chart = bot.grafik_ciz(bot.ozet_yazdir(df, critical), label, os.path.join(folder, 'rapor.png'))
            with open(chart, 'rb') as photo:
                response = requests.post('https://api.telegram.org/bot' + os.environ['TELEGRAM_BOT_TOKEN'] + '/sendPhoto',
                    data={'chat_id': os.environ['TELEGRAM_CHAT_ID'], 'caption': label}, files={'photo': photo}, timeout=20)
                if not response.ok:
                    raise RuntimeError('Grafik gönderilemedi')
        send(label + '\n\n' + report)
    except (Exception, SystemExit):
        app.logger.warning('Rapor tamamlanamadı; hassas hata ayrıntıları kaydedilmedi')
        try:
            send('Rapor tamamlanamadı. Biraz sonra tekrar dene; bağlantı veya API kotası sorunu olabilir.')
        except Exception:
            pass
    return {'ok': True}
