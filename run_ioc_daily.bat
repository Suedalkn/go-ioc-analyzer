@echo off
REM IOC Günlük Analiz - Task Scheduler ile her gün 02:00'de çalıştırılacak
REM VT_API_KEY ve diğer API key'leri burada veya Sistem Ortam Değişkenlerinde tanımlanmalı

cd /d "%~dp0"

REM API Key'leri burada ayarlayabilirsiniz (güvenlik için ortam değişkeni tercih edilir):
REM set VT_API_KEY=buraya-virustotal-keyinizi-yapistirin
REM set THREATFOX_AUTH_KEY=buraya-abuse-ch-keyinizi-yapistirin
REM set URLHAUS_AUTH_KEY=buraya-abuse-ch-keyinizi-yapistirin
REM set OTX_API_KEY=buraya-otx-keyinizi-yapistirin

REM Programı çalıştır (exe veya go run)
if exist "iocanaliz.exe" (
    iocanaliz.exe
) else if exist "iocanaliz.exe" (
    iocanaliz.exe
) else (
    go run iocanaliz.go
)

REM Log için tarih ekle
echo [%date% %time%] IOC analiz tamamlandi. >> ioc_daily_log.txt

REM Manuel calistirmada cikti gormek icin pause kullanin; Task Scheduler icin kaldirin:
REM pause
