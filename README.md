# 🛡️ Go-IOC Daily Analyzer

Go-IOC Daily Analyzer, siber güvenlik uzmanları ve analistler için tasarlanmış **otomatik bir Tehdit İstihbaratı (Threat Intelligence)** toplama ve zenginleştirme (enrichment) aracıdır.

Bu proje, her gün düzenli olarak açık kaynaklı istihbarat (OSINT) platformlarına bağlanır, en yeni Zararlı Yazılım (Malware) IP'lerini, Domain'lerini ve dosya kimliklerini (Hash) toplar. Ardından bu verileri VirusTotal ve AbuseIPDB gibi global güvenlik motorlarında taratarak risk skorlarını çıkarır ve incelemeye hazır, temiz bir **CSV veri setine** otomatik olarak kaydeder.

---

## 🏗️ Sistemin Genel Mimarisi

Sistem, temel olarak 3 ana aşamadan oluşur: 
**Toplama (Aggregator) -> Tekilleştirme (Normalization) -> Zenginleştirme (Enrichment).**

```mermaid
graph TD
    A([Zamanlanmış Görev / BAT Dosyası]) --> B{Veri Kaynaklarına Bağlan}
    
    B --> C1[AlienVault OTX API]
    B --> C2[MalwareBazaar Public API]
    B --> C3[ThreatFox API]
    
    C1 --> D[Ham IOC Verilerini Çek<br>IP, Domain, Hash, URL]
    C2 --> D
    C3 --> D
    
    D --> E[Verileri Ayrıştır ve Ortak Formata Çevir]
    E --> F[Tekilleştirme / Filtreleme<br>Daha önceden çekilenleri ele]
    
    F --> G{Güvenlik Motorları Analizi}
    
    G --> H1[VirusTotal v3 API<br>Skor ve Analiz Testi]
    G --> H2[AbuseIPDB API<br>Sadece IP Adresleri için Test]
    
    H1 --> I[Verileri CSV Formatına Hazırla]
    H2 --> I
    
    I --> J[(ioc_daily.csv Dosyasına Kaydet)]

    style A fill:#f9f,stroke:#333,stroke-width:2px
    style J fill:#a2fca2,stroke:#333,stroke-width:2px
    style G fill:#fca2a2,stroke:#333,stroke-width:2px
```

---

## 🛠️ Kullanılan Teknolojiler ve Platformlar

1. **Golang (Go):** Projenin ana omurgasıdır. Go'nun hızlı HTTP istekleri (net/http API) yapabilmesi, veri seti manipülasyonundaki performansı ve çapraz platform (Windows/Linux) çalışabilmesi sebebiyle tercih edilmiştir.
2. **AlienVault OTX:** Gelişmiş sürekli tehdit gruplarına ait IOC'leri çekmek için kullanılır.
3. **MalwareBazaar:** Günlük olarak piyasaya sürülen/tespit edilen en taze ve aktif virüs hash'lerini şifresiz bir şekilde çeker.
4. **ThreatFox:** Saldırganlara ait Komuta Kontrol (C&C) sunucu adreslerini, Botnet IP'lerini ve zombi bilgisayar ağlarını bulmak için kullanılır.
5. **VirusTotal v3 API:** Toplanan bütün verilerin dünyadaki ~95 farklı antivirüs firması tarafından sayılıp sayılmadığını kontrol ederek `Güvenlik Skoru` çıkarır.
6. **AbuseIPDB API:** Tespit edilen veriler IP adresi ise, bu adresin daha önceden e-posta spamı veya ağ taraması (Scanning) gibi illegal faaliyetlere karışıp karışmadığına bakar.

---

## 🚀 Kurulum & Çalıştırma

### 1. Gereksinimler
- Bilgisayarınızda (veya çalıştırmak istediğiniz sunucuda) [Go (Golang)](https://golang.org/) yüklü olmalıdır.
- Projede dış paket olarak `.env` değişkenlerini okumak için `godotenv` kullanılmıştır. Modül dosyası `go.mod` içerisinde mevcuttur (Yoksa: `go get github.com/joho/godotenv`).

### 2. API Anahtarlarını Ayarlama (Configuration)
Proje klasörünün içerisine `.env` adında bir dosya oluşturun ve elinizdeki API anahtarlarını aşağıdaki formatta içine yapıştırın:

```ini
VT_API_KEY=sizin_virustotal_anahtariniz
OTX_API_KEY=sizin_alienvault_anahtariniz
ABUSEIPDB_API_KEY=sizin_abuseipdb_anahtariniz
THREATFOX_AUTH_KEY=sizin_threatfox_anahtariniz

# Istege Bagli Ayarlar:
IOC_LIMIT=20          # Gunluk kac yeni veri islenecegi (VT limitlerine takilmamak icin)
OUTPUT_CSV=./ioc_daily.csv  # Verilerin kaydedilecegi dosya adi
```
*(Not: MalwareBazaar public olduğu için key gerektirmez)*

### 3. Otomatik veya Manuel Çalıştırma
Projeyi manuel olarak derleyip test etmek için bilgisayar terminalinden proje konumuna giderek şu komutu çalıştırabilirsiniz:
```bash
go run ıocanaliz.go
```
**(Öneri):** Proje dizinindeki `run_ioc_daily.bat` script tetikleyicisini Windows Görev Zamanlayıcısına (Task Scheduler) ekleyerek sistemin efor harcamadan her gün gece saatlerinde kendi kendine taze veri çekmesini sağlayabilirsiniz.

---

## 📊 Çıktı (CSV) Formatı Nasıl Okunur?

Proje verileri Excel dahil tüm popüler tablo programlarıyla uyumlu çalışması için **; (Noktalı Virgül ve Boşluk)** ayırıcılı bir CSV olarak üretir.

Sütunlar ve Anlamları:
- **`date_utc`** : Verinin çekilip CSV'ye eklendiği tarih.
- **`source`** : Verinin hangi platformdan geldiği (Örn: OTX, ThreatFox).
- **`ioc`** : Zararlı verinin kendisi (Hash Kimliği, Zararlı IP veya Domain linki).
- **`ioc_type`** : Sistem tespitidir. Verinin formatının ne odluğunu belirtir (ip, domain, hash, url vb.)
- **`vt_score`** : **(Önemli)** VirusTotal'deki mevcut tehlike skorudur. Örn: `13/94` (94 güvenlik kalkanından 13'ü zararlı buldu anlamına gelir.)
- **`vt_link`** : Tabloda en sonda yer alan, tıklandığında sizi o virüsün detaylı analiz ve davranış haritasına (VirusTotal profiline) yönlendiren hızlı bağlantı linkidir. 

---
_Geliştirici: Sueda Nur Alkan - Güvenli taramalar dileriz 🛡️_
