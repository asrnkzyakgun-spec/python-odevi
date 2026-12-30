# Siber Güvenlik Analiz ve Alarm Botu

Python ve Yapay Zeka dersi final projesi için hazırlanan bu bot, güncel güvenlik açıklarını takip etmek ve bunları anlaşılır bir rapor halinde Telegram üzerinden göstermek amacıyla oluşturuldu.

## Proje nasıl çalışıyor?

1. NVD API üzerinden seçilen tarihe ait güvenlik açıkları çekiliyor.
2. Gelen veriler Pandas ile düzenleniyor ve risk skoru 7 ve üzeri olan kayıtlar ayrılıyor.
3. En sık karşılaşılan zafiyet türlerini gösteren filigranlı grafik oluşturuluyor.
4. En riskli kayıtlar Gemini API'ye gönderiliyor ve alınabilecek önlemler özetleniyor.
5. Analiz sonucu ve grafik Telegram botu üzerinden gönderiliyor.

## Kullanılan araçlar

- Python
- NVD API ve Requests
- Pandas
- Matplotlib ve Seaborn
- Google Gemini API
- Telegram Bot API
- Flask ve SQLite

## Kurulum

Proje klasörünü açtıktan sonra gerekli kütüphaneleri kurun:

```bash
pip install -r requirements.txt
```

Proje klasöründe bir `.env` dosyası oluşturup kendi API bilgilerinizi ekleyin:

```env
GEMINI_API_KEY=BURAYA_GEMINI_ANAHTARI
TELEGRAM_BOT_TOKEN=BURAYA_BOT_TOKENI
TELEGRAM_CHAT_ID=BURAYA_CHAT_ID
WEBHOOK_SECRET=BURAYA_GIZLI_WEBHOOK_ANAHTARI
```

Bu dosya kişisel API bilgilerini içerdiği için GitHub'a yüklenmemelidir.

Terminalden rapor almak için:

```bash
python siber_bot.py
```

Program tarih ister. Tarih girmeden Enter'a basıldığında son üç günün verileri kullanılır.

## Telegram komutları

| Komut | Açıklama |
| --- | --- |
| `/rapor` | Son üç güne ait raporu hazırlar. |
| `/rapor 18.12.2026` | Belirtilen tarihin raporunu hazırlar. |
| `/skor` | Son üç günün güvenlik skorunu gösterir. |
| `/skor 18.12.2026` | Belirtilen günün güvenlik skorunu gösterir. |
| `/yardim` | Kullanılabilecek komutları gösterir. |

## Dosyalar

- `siber_bot.py`: Veri çekme, veri işleme, grafik oluşturma, Gemini analizi ve Telegram'a gönderme işlemleri.
- `app.py`: Telegram üzerinden gelen komutları karşılayan Flask uygulaması.
- `register_webhook.py`: Yayındaki HTTPS adresini Telegram botuna bağlamak için kullanılan dosya.
- `wsgi_example.py`: PythonAnywhere için örnek WSGI yapılandırması.
- `requirements.txt`: Projede kullanılan Python kütüphaneleri.

## Kaynaklar

- [NVD](https://nvd.nist.gov/)
- [Pandas](https://pandas.pydata.org/)
- [Gemini API](https://ai.google.dev/)
- [Telegram Bot API](https://core.telegram.org/bots/api)

