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
HELP = '/rapor → son 3 gün\n/rapor 18.12.2026 → belirtilen gün\n/skor → son 3 günün risk skoru\n/skor 18.12.2026 → belirtilen günün risk skoru\n/yardim → yardım'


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
    if command in ('/rapor', '/skor') and len(parts) == 1:
        end = datetime.now(timezone.utc).replace(tzinfo=None)
        return end - timedelta(days=3), end
    if len(parts) == 1:
        value = parts[0]
    elif len(parts) == 2 and command in ('/rapor', '/skor'):
        value = parts[1]
    else:
        raise ValueError()
    start = datetime.strptime(value, '%d.%m.%Y')
    if start > datetime.now(timezone.utc).replace(tzinfo=None):
        raise ValueError()
    return start, start + timedelta(days=1, seconds=-1)


def guvenlik_skoru(df):
    """NVD'deki puanlı kayıtların 1–10 arası özel risk göstergesi."""
    if df.empty:
        return None
    puanlar = df['skor'].dropna()
    puanlar = puanlar[puanlar.between(0, 10)]
    if puanlar.empty:
        return None

    ortalama = puanlar.mean()
    yuksek_oran = (puanlar >= 7).mean()
    kritik_oran = (puanlar >= 9).mean()
    risk = 0.50 * (ortalama / 10) + 0.30 * yuksek_oran + 0.20 * kritik_oran
    return max(1, min(10, 10 - round(9 * risk)))


def skor_raporu(df, start, end):
    skor = guvenlik_skoru(df)
    if skor is None:
        return 'Bu tarih için puanı bulunan zafiyet kaydı yok. Yetersiz veri.'

    puanlar = df['skor'].dropna()
    puanlar = puanlar[puanlar.between(0, 10)]
    if skor >= 9:
        durum = 'Çok düşük risk'
    elif skor >= 7:
        durum = 'Düşük risk'
    elif skor >= 5:
        durum = 'Orta risk'
    elif skor >= 3:
        durum = 'Yüksek risk'
    else:
        durum = 'Çok yüksek risk'

    tarih = start.strftime('%d.%m.%Y')
    if start.date() != end.date():
        tarih += ' - ' + end.strftime('%d.%m.%Y')

    return (
        f"🛡️ Güvenlik skoru: {skor}/10\n"
        f"Tarih: {tarih}\n"
        f"Durum: {durum}\n"
        f"Puanlı zafiyet: {len(puanlar)}\n"
        f"Ortalama CVSS: {puanlar.mean():.1f}/10\n"
        f"Yüksek ve kritik (7+): {int((puanlar >= 7).sum())}\n"
        f"Kritik (9+): {int((puanlar >= 9).sum())}\n\n"
        "10 en düşük, 1 en yüksek göreceli risktir. Bu özel gösterge "
        "NVD'de yayımlanan puanlı zafiyetleri değerlendirir; "
        "bir sistemin gerçek güvenliğini ölçmez."
    )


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
        parts = text.strip().split()
        if not parts:
            send(HELP)
            return {'ok': True}
        command = parts[0].split('@')[0].lower()
        if command in ('/start', '/help', '/yardim'):
            send(HELP)
            return {'ok': True}
        try:
            start, end = date_range(text[:200])
        except ValueError:
            send('Geçerli tarih yaz: ' + ('/skor' if command == '/skor' else '/rapor') + ' 18.12.2026\n' + HELP)
            return {'ok': True}
        if command == '/skor':
            send('Güvenlik skoru hesaplanıyor...')
            df = bot.dataframe_olustur(bot.zafiyet_cek(start, end))
            send(skor_raporu(df, start, end))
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
