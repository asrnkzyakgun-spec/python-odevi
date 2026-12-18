"""Siber Guvenlik Analiz ve Alarm Botu - Otomatize Veri Boru Hatti (Pipeline)

Akis:
  1) NVD API'den son gunlerin zafiyetlerini (CVE) canli cek
  2) Pandas ile risk skoru 7 ve ustu olanlari filtrele, grupla, grafik ciz
  3) Gemini (LLM) ile sistem yoneticileri icin analiz yaptir
  4) Raporu ve grafigi Telegram botu ile gonder
"""
import os
import time
import requests
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime, timedelta
from dotenv import load_dotenv

# .env dosyasindaki anahtarlari okur (anahtarlar koda yazilmaz)
load_dotenv()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

# Ayarlar
GUN_SAYISI = 3        # kac gun geriye bakilacak
MIN_SKOR = 7.0        # bundan dusuk risk skorlu zafiyetler elenir
MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")   # Gemini modeli (hafif model, daha az yogun)

# NVD zafiyet turunu sadece kodla verir (ornek: CWE-79). Okunmasi kolay olsun diye
# sik gorulen kodlarin adlarini sozlukte tutuyoruz. Sozlukte olmayan kod aynen yazilir.
CWE_ADLARI = {
    "CWE-79": "XSS (Betik Enjeksiyonu)",
    "CWE-78": "Isletim Sistemi Komut Enjeksiyonu",
    "CWE-77": "Komut Enjeksiyonu",
    "CWE-74": "Enjeksiyon",
    "CWE-89": "SQL Enjeksiyonu",
    "CWE-22": "Dizin Gecisi (Path Traversal)",
    "CWE-502": "Guvensiz Deserialization",
    "CWE-306": "Kimlik Dogrulama Eksik",
    "CWE-287": "Hatali Kimlik Dogrulama",
    "CWE-352": "CSRF (Sahte Istek)",
    "CWE-119": "Bellek Siniri Asimi",
    "CWE-416": "Use After Free (Bellek)",
    "CWE-787": "Bellek Disi Yazma",
    "CWE-125": "Bellek Disi Okuma",
    "CWE-94": "Kod Enjeksiyonu",
    "CWE-95": "Eval Enjeksiyonu",
    "CWE-88": "Arguman Enjeksiyonu",
    "CWE-434": "Tehlikeli Dosya Yukleme",
    "CWE-918": "SSRF (Sunucu Tarafli Istek)",
    "CWE-862": "Yetkilendirme Eksik",
    "CWE-863": "Hatali Yetkilendirme",
    "CWE-20": "Hatali Girdi Dogrulama",
    "CWE-798": "Gomulu Sifre",
    "CWE-121": "Stack Tasmasi",
    "CWE-120": "Tampon Tasmasi",
    "CWE-200": "Bilgi Sizintisi",
    "CWE-269": "Hatali Yetki Yonetimi",
}


# ---------------------------------------------------------------
# ADIM 1: NVD API'den canli veri cekme
# ---------------------------------------------------------------
def tarih_sor():
    """Kullanicidan tarih ister. Enter'a basilirsa son GUN_SAYISI gun alinir."""
    try:
        giris = input("Tarih girin (GG.AA.YYYY) veya son " + str(GUN_SAYISI)
                      + " gun icin Enter'a basin: ")
    except EOFError:
        # Zamanlanmis gorevde klavye olmadigi icin soruya cevap verilemez
        giris = ""
    if giris.strip() == "":
        bitis = datetime.now()
        return bitis - timedelta(days=GUN_SAYISI), bitis

    try:
        gun = datetime.strptime(giris.strip(), "%d.%m.%Y")
    except ValueError:
        raise SystemExit("HATA: Tarih bicimi yanlis. Ornek: 27.11.2026")
    # Girilen gunun basindan sonuna kadar
    return gun, gun + timedelta(hours=23, minutes=59, seconds=59)


def zafiyet_cek(baslangic, bitis):
    """NVD API'den baslangic-bitis arasindaki zafiyetleri JSON olarak ceker."""
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    bicim = "%Y-%m-%dT%H:%M:%S.000"   # NVD'nin istedigi tarih bicimi

    parametreler = {
        "pubStartDate": baslangic.strftime(bicim),
        "pubEndDate": bitis.strftime(bicim),
        "resultsPerPage": 2000,
    }

    try:
        yanit = requests.get(url, params=parametreler, timeout=25)
        yanit.raise_for_status()   # 4xx / 5xx ise hata verir
    except requests.exceptions.Timeout:
        raise SystemExit("HATA: NVD API zaman asimina ugradi.")
    except requests.exceptions.ConnectionError:
        raise SystemExit("HATA: Baglanti kurulamadi (internet veya SSL).")
    except requests.exceptions.HTTPError as hata:
        raise SystemExit("HATA: NVD API hata dondurdu: " + str(hata))

    veri = yanit.json()   # JSON -> Python sozlugu
    return veri["vulnerabilities"]


# ---------------------------------------------------------------
# ADIM 2: Pandas ile isleme ve grafik
# ---------------------------------------------------------------
def dataframe_olustur(zafiyetler):
    """Ham JSON'dan sadece lazim olan alanlari alip DataFrame yapar."""
    satirlar = []
    for z in zafiyetler:
        cve = z["cve"]
        metrikler = cve.get("metrics", {})

        # Risk skoru: once CVSS v3.1, yoksa v4.0, yoksa v3.0'a bak
        skor = None
        for anahtar in ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30"]:
            if anahtar in metrikler:
                skor = metrikler[anahtar][0]["cvssData"]["baseScore"]
                break
        if skor is None:
            continue   # skoru olmayan kaydi atla

        # Zafiyet turu (CWE kodu), yoksa "Belirsiz"
        # .get() ile okuyoruz: alan hic yoksa hata vermez, bos liste doner
        tur = "Belirsiz"
        zayifliklar = cve.get("weaknesses", [])
        if len(zayifliklar) > 0:
            tur = zayifliklar[0]["description"][0]["value"]

        satirlar.append({
            "cve_id": cve["id"],
            "skor": skor,
            "tur": tur,
            "aciklama": cve["descriptions"][0]["value"],
        })
    return pd.DataFrame(satirlar)


def kritik_filtrele(df):
    """Risk skoru MIN_SKOR ve uzeri olanlari secer, skora gore siralar."""
    kritik = df[df["skor"] >= MIN_SKOR]
    kritik = kritik.sort_values("skor", ascending=False)
    return kritik


def ozet_yazdir(df, kritik):
    """Toplam, kritik sayisi ve en cok gorulen zafiyet turlerini yazdirir."""
    print("      Toplam skorlu zafiyet:", len(df))
    print("      Skoru >=", MIN_SKOR, "olan kritik zafiyet:", len(kritik))
    print("      Ortalama risk skoru:", round(kritik["skor"].mean(), 1))

    # groupby ile zafiyet turlerini say, en cok gorulen 5 tanesini al
    tur_sayilari = kritik.groupby("tur").size().reset_index(name="adet")
    tur_sayilari = tur_sayilari.sort_values("adet", ascending=False).head(5)
    print("\n      En cok gorulen zafiyet turleri:")
    print(tur_sayilari.to_string(index=False))
    return tur_sayilari


def grafik_ciz(tur_sayilari, tarih_metni, dosya="siber_grafik.png"):
    """Zafiyet turu dagilimini Seaborn ile cizer, filigran ekler, kaydeder."""
    plt.figure(figsize=(9, 5))
    # Kodun yanina adini yaz: "XSS (Betik Enjeksiyonu) - CWE-79". Adi bilinmiyorsa sadece kod
    etiketler = []
    for kod in tur_sayilari["tur"]:
        if kod in CWE_ADLARI:
            etiketler.append(CWE_ADLARI[kod] + "\n" + kod)
        else:
            etiketler.append(kod)
    sns.barplot(x=tur_sayilari["adet"].values, y=etiketler, color="firebrick")
    plt.title("Kritik Zafiyetlerde En Cok Gorulen Turler (Skor >= 7)\nTarih: " + tarih_metni)
    plt.xlabel("Adet")
    plt.ylabel("Zafiyet Turu (CWE)")
    # Filigran: grafigin ortasinda soluk, egik yazi
    plt.text(0.5, 0.5, "Python ve Yapay Zeka Final Projesi",
             transform=plt.gcf().transFigure, fontsize=22, color="gray",
             alpha=0.25, ha="center", va="center", rotation=25)
    plt.tight_layout()
    plt.savefig(dosya, dpi=150)
    plt.close()
    return dosya


# ---------------------------------------------------------------
# ADIM 3: LLM (Gemini) ile analiz
# ---------------------------------------------------------------
def prompt_hazirla(kritik):
    """En riskli 10 zafiyeti rol tanimli bir istemin icine yerlestirir."""
    satirlar = ""
    for i, satir in kritik.head(10).iterrows():
        kisa = satir["aciklama"][:200].replace("\n", " ")
        satirlar += "- " + satir["cve_id"] + " (skor " + str(satir["skor"]) + "): " + kisa + "\n"

    prompt = (
        "Sen deneyimli bir siber guvenlik uzmanisin. "
        "Asagidaki guvenlik aciklarini incele ve sistem yoneticileri icin "
        "acil alinmasi gereken 3 onlemi Turkce olarak kisa maddeler halinde ozetle.\n\n"
        + satirlar
    )
    return prompt


def llm_analiz(prompt):
    """Istemi Gemini API'ye gonderir ve cevabi metin (string) olarak dondurur."""
    url = "https://generativelanguage.googleapis.com/v1beta/models/" + MODEL + ":generateContent"
    basliklar = {"x-goog-api-key": GEMINI_API_KEY}
    govde = {"contents": [{"parts": [{"text": prompt}]}]}

    # Sunucu yogunsa (503) hemen vazgecme, 3 kez dene
    for deneme in range(1, 2):
        try:
            yanit = requests.post(url, headers=basliklar, json=govde, timeout=25)
            yanit.raise_for_status()
            veri = yanit.json()
            return veri["candidates"][0]["content"]["parts"][0]["text"]
        except requests.exceptions.RequestException as hata:
            print("Gemini istegi basarisiz oldu.")
            if deneme == 1:
                raise SystemExit("HATA: Gemini API cagrisi basarisiz oldu.")
            time.sleep(10)   # 10 saniye bekleyip tekrar dene


# ---------------------------------------------------------------
# ADIM 4: Telegram botu ile bildirim
# ---------------------------------------------------------------
def telegram_gonder(rapor, grafik_dosyasi, tarih_metni):
    """Once grafigi, sonra analiz raporunu Telegram'a gonderir."""
    temel = "https://api.telegram.org/bot" + TELEGRAM_BOT_TOKEN

    try:
        # 1) Grafigi fotograf olarak gonder
        with open(grafik_dosyasi, "rb") as f:
            yanit = requests.post(
                temel + "/sendPhoto",
                data={"chat_id": TELEGRAM_CHAT_ID, "caption": "Gunluk Siber Guvenlik Raporu - " + tarih_metni},
                files={"photo": f},
                timeout=25,
            )
        yanit.raise_for_status()

        # 2) Analiz metnini mesaj olarak gonder
        yanit = requests.post(
            temel + "/sendMessage",
            data={"chat_id": TELEGRAM_CHAT_ID, "text": "Rapor tarihi: " + tarih_metni + "\n\n" + rapor},
            timeout=25,
        )
        yanit.raise_for_status()
    except requests.exceptions.RequestException as hata:
        raise SystemExit("HATA: Telegram gonderimi basarisiz: " + str(hata))


# ---------------------------------------------------------------
# ANA PROGRAM
# ---------------------------------------------------------------
if __name__ == "__main__":
    baslangic, bitis = tarih_sor()
    # Rapor basliklarinda gosterilecek tarih yazisi
    if baslangic.date() == bitis.date():
        tarih_metni = baslangic.strftime("%d.%m.%Y")
    else:
        tarih_metni = baslangic.strftime("%d.%m.%Y") + " - " + bitis.strftime("%d.%m.%Y")
    print("[1/4] NVD API'den " + baslangic.strftime("%d.%m.%Y") + " - "
          + bitis.strftime("%d.%m.%Y") + " arasi zafiyetler cekiliyor...")
    zafiyetler = zafiyet_cek(baslangic, bitis)
    if len(zafiyetler) == 0:
        raise SystemExit("Bu tarih araligi icin kayit bulunamadi.")
    print("      " + str(len(zafiyetler)) + " kayit alindi.\n")

    print("[2/4] Veri Pandas ile isleniyor...")
    df = dataframe_olustur(zafiyetler)
    kritik = kritik_filtrele(df)
    tur_sayilari = ozet_yazdir(df, kritik)
    grafik_dosyasi = grafik_ciz(tur_sayilari, tarih_metni)
    print("      Grafik kaydedildi:", grafik_dosyasi, "\n")

    print("[3/4] Gemini ile analiz yapiliyor...")
    if not GEMINI_API_KEY:
        raise SystemExit("      GEMINI_API_KEY bulunamadi. .env dosyasina yazin.")
    rapor = llm_analiz(prompt_hazirla(kritik))
    print(rapor + "\n")

    print("[4/4] Telegram'a gonderiliyor...")
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        raise SystemExit("      TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID bulunamadi. .env dosyasina yazin.")
    telegram_gonder(rapor, grafik_dosyasi, tarih_metni)
    print("      Rapor ve grafik Telegram'a gonderildi.")
