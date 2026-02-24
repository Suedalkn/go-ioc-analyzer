package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type IOC struct {
	DateUTC   string
	Source    string
	IOCRaw    string
	IOCType   string // ip|domain|url|hash
	FirstSeen string
	Tags      string

	// VirusTotal
	VTMalicious  int
	VTSuspicious int
	VTUndetected int
	VTTotal      int
	VTReputation int
	VTLink       string

	// AbuseIPDB (IP only)
	AbuseIPDBScore        int
	AbuseIPDBTotalReports int
}

var (
	reHash = regexp.MustCompile(`(?i)^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$`)
	reURL  = regexp.MustCompile(`(?i)^https?://`)
	reDom  = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

func main() {
	loadEnvFile()
	outCSV := getenv("OUTPUT_CSV", "./ioc_daily.csv")
	iocLimit := parseInt(getenv("IOC_LIMIT", "20"), 20)
	//iocLimit := parseInt(getenv("IOC_LIMIT", "0"), 0) // 0 demek LİMİTSİZ demektir
	//iocLimit := parseInt(getenv("IOC_LIMIT", "20"), 20)
	//bu satırda ben limiti 20 belirledim ama donanımsal ve zamansal olarak sıkıntı yaşandığı için limiti kıstım.
	debugMode := isDebugEnabled()
	if debugMode {
		fmt.Println("[DEBUG] Mod aktif: Her istek sonrasi CSV kaydedilecek, detayli log.")
	}

	vtKey := strings.TrimSpace(os.Getenv("VT_API_KEY"))
	if vtKey == "" {
		fmt.Println("HATA: VT_API_KEY zorunludur. Lütfen ortam değişkeni olarak ayarlayın.")
		fmt.Println("Örnek (PowerShell): $env:VT_API_KEY = \"your-key-here\"")
		fmt.Println("Örnek (CMD): set VT_API_KEY=your-key-here")
		fmt.Println("Key almak için: https://www.virustotal.com/gui/my-apikey")
		os.Exit(1)
	}

	threatFoxKey := strings.TrimSpace(os.Getenv("THREATFOX_AUTH_KEY"))
	urlhausKey := strings.TrimSpace(os.Getenv("URLHAUS_AUTH_KEY"))
	otxKey := strings.TrimSpace(os.Getenv("OTX_API_KEY"))
	abuseIPDBKey := strings.TrimSpace(os.Getenv("ABUSEIPDB_API_KEY"))
	if urlhausKey == "" {
		fmt.Println("WARN: URLHAUS_AUTH_KEY boş. URLhaus recent.csv çekilemeyecek.")
	}
	if otxKey == "" {
		fmt.Println("INFO: OTX_API_KEY boş. OTX kaynağı atlanacak.")
	}
	if abuseIPDBKey == "" {
		fmt.Println("INFO: ABUSEIPDB_API_KEY boş. AbuseIPDB enrichment atlanacak.")
	}

	ctx := context.Background()
	client := &http.Client{Timeout: 45 * time.Second}

	// 1) IOC topla
	var all []IOC

	fmt.Println("[1/5] IOC kaynaklarından veri toplanıyor...")
	mb, err := fetchMalwareBazaarRecent(ctx, client, 100)
	if err != nil {
		fmt.Println("MalwareBazaar error:", err)
	} else {
		all = append(all, mb...)
		if debugMode {
			fmt.Printf("  [DEBUG] MalwareBazaar: %d IOC\n", len(mb))
		}
	}

	tf, err := fetchThreatFoxIOCs(ctx, client, threatFoxKey, 1)
	if err != nil {
		fmt.Println("ThreatFox error:", err)
	} else {
		all = append(all, tf...)
		if debugMode {
			fmt.Printf("  [DEBUG] ThreatFox: %d IOC\n", len(tf))
		}
	}

	if urlhausKey != "" {
		uh, err := fetchURLhausRecentCSV(ctx, client, urlhausKey, 300)
		if err != nil {
			fmt.Println("URLhaus error:", err)
		} else {
			all = append(all, uh...)
			if debugMode {
				fmt.Printf("  [DEBUG] URLhaus: %d IOC\n", len(uh))
			}
		}
	}

	if otxKey != "" {
		otx, err := fetchOTXSubscribedPulseIndicators(ctx, client, otxKey, 20)
		if err != nil {
			fmt.Println("OTX error:", err)
		} else {
			all = append(all, otx...)
			if debugMode {
				fmt.Printf("  [DEBUG] OTX: %d IOC\n", len(otx))
			}
		}
	}

	// 2) Normalize + filtrele
	fmt.Printf("[2/5] Toplam %d IOC toplandı. Normalize ediliyor...\n", len(all))
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	var normalized []IOC
	for _, i := range all {
		t := detectType(i.IOCRaw)
		if t == "" {
			continue
		}
		i.DateUTC = nowUTC
		i.IOCType = t
		normalized = append(normalized, i)
	}

	// 3) CSV + duplicate set
	fmt.Printf("[3/5] %d IOC normalize edildi (geçerli tip). CSV hazırlanıyor...\n", len(normalized))
	csvFile, seen, err := openOrCreateCSV(outCSV)
	if err != nil {
		panic(err)
	}
	defer func() {
		_ = csvFile.Close()
	}()

	// 4) Rate limits (basit)
	vtTicker := time.NewTicker(16 * time.Second)  // VT public için güvenli aralık
	ipdbTicker := time.NewTicker(2 * time.Second) // AbuseIPDB için çok agresif olmamak adına
	defer vtTicker.Stop()
	defer ipdbTicker.Stop()

	// 5) Enrich + yaz
	saveEvery := 20
	if debugMode {
		saveEvery = 1 // Debug: Her istek sonrasi CSV kaydet
	}
	var vtQueryCount, writtenCount int
	totalNew := 0
	for _, i := range normalized {
		k := i.Source + "|" + i.IOCRaw
		if !seen[k] {
			totalNew++
		}
	}
	processLimit := totalNew
	if iocLimit > 0 && totalNew > iocLimit {
		processLimit = iocLimit
		fmt.Printf("[4/5] IOC_LIMIT=%d: Bu çalıştırmada max %d yeni IOC işlenecek (kalan %d sonraki çalıştırmada).\n", iocLimit, processLimit, totalNew-iocLimit)
	}
	fmt.Printf("[4/5] VirusTotal ile zenginleştirme başlıyor (%d IOC)...\n", processLimit)
	fmt.Printf("      Her IOC ~16 sn (VT rate limit). Tahmini süre: ~%d dakika.\n", (processLimit*16)/60)
	for idx := range normalized {
		if writtenCount >= iocLimit && iocLimit > 0 {
			fmt.Printf("  [4/5] IOC_LIMIT (%d) ulaşıldı. Durduruluyor. Kalan IOC'ler sonraki çalıştırmada işlenecek.\n", iocLimit)
			break
		}
		key := normalized[idx].Source + "|" + normalized[idx].IOCRaw
		if seen[key] {
			continue
		}

		// AbuseIPDB sadece IP için
		if abuseIPDBKey != "" && normalized[idx].IOCType == "ip" {
			<-ipdbTicker.C
			enrichWithAbuseIPDB(ctx, client, abuseIPDBKey, &normalized[idx])
		}

		// VirusTotal (zorunlu)
		<-vtTicker.C
		if debugMode {
			fmt.Printf("  [DEBUG] VT istegi #%d: %s (%s)\n", vtQueryCount+1, normalized[idx].IOCType, truncateIOC(normalized[idx].IOCRaw, 50))
		}
		enrichWithVT(ctx, client, vtKey, &normalized[idx])
		vtQueryCount++
		if debugMode {
			fmt.Printf("  [DEBUG] VT yanit: malicious=%d suspicious=%d\n", normalized[idx].VTMalicious, normalized[idx].VTSuspicious)
		}

		if err := appendRowCSV(csvFile, normalized[idx]); err != nil {
			fmt.Println("CSV append error:", err)
			continue
		}
		writtenCount++
		seen[key] = true

		// Her istek sonrasi CSV kaydet (debug) veya her saveEvery IOC'de
		shouldSave := debugMode || writtenCount%saveEvery == 0
		if shouldSave {
			csvFile.Sync() // Dosyay diske zorla yazdir (flush karsiligi)
			if debugMode {
				fmt.Printf("  [DEBUG] CSV kaydedildi (%d. satir) | %s\n", writtenCount, outCSV)
			}
		}
		// İlerleme göster
		if writtenCount == 1 || writtenCount%5 == 0 || writtenCount%saveEvery == 0 || debugMode {
			msg := fmt.Sprintf("  [4/5] %d/%d işlendi | Son: %s", writtenCount, processLimit, truncateIOC(normalized[idx].IOCRaw, 45))
			if shouldSave && !debugMode {
				msg += " | CSV kaydedildi"
			}
			fmt.Println(msg)
		}
	}

	csvFile.Sync()
	fmt.Println("[5/5] Tamamlandı.")
	fmt.Printf("ÖZET: İşlenen=%d | CSV'ye yazılan=%d | VT sorgu=%d | Dosya=%s\n",
		writtenCount, writtenCount, vtQueryCount, outCSV)
	if iocLimit > 0 && totalNew > writtenCount {
		fmt.Printf("      (IOC_LIMIT=%d; %d IOC sonraki çalıştırmada işlenecek)\n", iocLimit, totalNew-writtenCount)
	}
}

/* -------------------- SOURCES -------------------- */

// MalwareBazaar: POST query=get_recent&selector=N
func fetchMalwareBazaarRecent(ctx context.Context, c *http.Client, latestN int) ([]IOC, error) {
	if latestN <= 0 {
		latestN = 100
	}
	form := fmt.Sprintf("query=get_recent&selector=%d", latestN)
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://mb-api.abuse.ch/api/v1/", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "ioc-daily/1.0")

	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)

	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}

	data, ok := raw["data"].([]any)
	if !ok {
		// data null/boş olabilir - boş liste dondur, hata verme
		if raw["data"] == nil {
			return []IOC{}, nil
		}
		if qs, _ := raw["query_status"].(string); qs != "" {
			return nil, fmt.Errorf("MalwareBazaar query_status=%s", qs)
		}
		return nil, fmt.Errorf("MalwareBazaar beklenmeyen yanit (data tipi: %T)", raw["data"])
	}

	var out []IOC
	for _, item := range data {
		m, _ := item.(map[string]any)
		sha256, _ := m["sha256_hash"].(string)
		firstSeen, _ := m["first_seen"].(string)
		signature, _ := m["signature"].(string)
		if sha256 == "" {
			continue
		}
		out = append(out, IOC{
			Source:    "MalwareBazaar",
			IOCRaw:    sha256,
			FirstSeen: firstSeen,
			Tags:      signature,
		})
	}
	return out, nil
}

// ThreatFox: POST JSON {"query":"get_iocs","days":N}
func fetchThreatFoxIOCs(ctx context.Context, c *http.Client, authKey string, days int) ([]IOC, error) {
	if days < 1 {
		days = 1
	}
	body := map[string]any{"query": "get_iocs", "days": days}
	j, _ := json.Marshal(body)

	req, _ := http.NewRequestWithContext(ctx, "POST", "https://threatfox-api.abuse.ch/api/v1/", bytes.NewReader(j))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ioc-daily/1.0")
	if authKey != "" {
		req.Header.Set("Auth-Key", authKey)
	}

	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)

	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		// HTML yanit (rate limit, Cloudflare vb.)
		snippet := strings.ReplaceAll(string(b), "\n", " ")
		if len(snippet) > 80 {
			snippet = snippet[:80] + "..."
		}
		return nil, fmt.Errorf("ThreatFox JSON parse hatasi (muhtemelen HTML/rate limit): %s", snippet)
	}

	data, ok := raw["data"].([]any)
	if !ok {
		if qs, _ := raw["query_status"].(string); qs != "" {
			return nil, fmt.Errorf("ThreatFox query_status=%s", qs)
		}
		return nil, fmt.Errorf("ThreatFox beklenmeyen yanit (data tipi: %T)", raw["data"])
	}

	var out []IOC
	for _, item := range data {
		m, _ := item.(map[string]any)
		ioc, _ := m["ioc"].(string)
		firstSeen, _ := m["first_seen"].(string)
		iocType, _ := m["ioc_type"].(string)
		malware, _ := m["malware"].(string)
		if ioc == "" {
			continue
		}
		out = append(out, IOC{
			Source:    "ThreatFox",
			IOCRaw:    ioc,
			FirstSeen: firstSeen,
			Tags:      strings.TrimSpace(iocType + ";" + malware),
		})
	}
	return out, nil
}

// URLhaus: recent.csv indir (Auth-Key gerekli)
// Kaynak: https://urlhaus-api.abuse.ch/files/exports/recent.csv?auth-key=...
func fetchURLhausRecentCSV(ctx context.Context, c *http.Client, authKey string, limit int) ([]IOC, error) {
	if limit <= 0 {
		limit = 200
	}
	u := "https://urlhaus-api.abuse.ch/files/exports/recent.csv?auth-key=" + url.QueryEscape(authKey)
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("User-Agent", "ioc-daily/1.0")

	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("URLhaus HTTP %d: %s", resp.StatusCode, string(b))
	}

	reader := csv.NewReader(resp.Body)
	reader.FieldsPerRecord = -1

	var out []IOC
	count := 0
	for {
		rec, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		// CSV içinde comment/header satırları olabilir
		if len(rec) == 0 {
			continue
		}
		if strings.HasPrefix(rec[0], "#") {
			continue
		}

		// recent.csv formatı zamanla değişebilir; genelde URL alanı kayıtta yer alır.
		// En güvenli yaklaşım: satırda http(s) başlayan ilk alanı IOC kabul et.
		var foundURL string
		for _, col := range rec {
			col = strings.TrimSpace(col)
			if reURL.MatchString(col) {
				foundURL = col
				break
			}
		}
		if foundURL == "" {
			continue
		}

		out = append(out, IOC{
			Source: "URLhaus",
			IOCRaw: foundURL,
			Tags:   "malware_url",
		})

		count++
		if count >= limit {
			break
		}
	}
	return out, nil
}

// OTX: Subscribed pulses -> her pulse detayından indicators çek
// Not: OTX API şeması pulse/indicator alanlarına göre değişebilir; bu fonksiyon “pratik minimal” çekim yapar.
func fetchOTXSubscribedPulseIndicators(ctx context.Context, c *http.Client, apiKey string, pulseLimit int) ([]IOC, error) {
	if pulseLimit <= 0 {
		pulseLimit = 20
	}

	// subscribed pulses
	// Örnek endpointler OTX external API dokümantasyonunda geçer.
	listURL := fmt.Sprintf("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=%d", pulseLimit)

	req, _ := http.NewRequestWithContext(ctx, "GET", listURL, nil)
	req.Header.Set("X-OTX-API-KEY", apiKey)
	req.Header.Set("User-Agent", "ioc-daily/1.0")

	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("OTX list HTTP %d: %s", resp.StatusCode, string(b))
	}

	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}

	results, ok := raw["results"].([]any)
	if !ok {
		return nil, errors.New("unexpected OTX pulses response (no results)")
	}

	var out []IOC
	for _, r := range results {
		m, _ := r.(map[string]any)
		pulseID, _ := m["id"].(string)
		pulseName, _ := m["name"].(string)
		if pulseID == "" {
			continue
		}

		// pulse detail
		detailURL := "https://otx.alienvault.com/api/v1/pulses/" + url.PathEscape(pulseID)
		dreq, _ := http.NewRequestWithContext(ctx, "GET", detailURL, nil)
		dreq.Header.Set("X-OTX-API-KEY", apiKey)
		dreq.Header.Set("User-Agent", "ioc-daily/1.0")

		dresp, err := c.Do(dreq)
		if err != nil {
			continue
		}
		db, _ := io.ReadAll(dresp.Body)
		_ = dresp.Body.Close()
		if dresp.StatusCode != 200 {
			continue
		}

		var d map[string]any
		if err := json.Unmarshal(db, &d); err != nil {
			continue
		}

		indicators, _ := d["indicators"].([]any)
		for _, it := range indicators {
			im, _ := it.(map[string]any)
			indicator, _ := im["indicator"].(string)
			iType, _ := im["type"].(string)
			created, _ := im["created"].(string)

			if indicator == "" {
				continue
			}

			out = append(out, IOC{
				Source:    "OTX",
				IOCRaw:    indicator,
				FirstSeen: created,
				Tags:      strings.TrimSpace(iType + ";" + pulseName),
			})
		}
	}

	return out, nil
}

/* -------------------- ENRICHMENT -------------------- */

// VirusTotal v3
func enrichWithVT(ctx context.Context, c *http.Client, apiKey string, i *IOC) {
	switch i.IOCType {
	case "hash":
		enrichVTFile(ctx, c, apiKey, i)
	case "domain":
		enrichVTGeneric(ctx, c, apiKey, i, "https://www.virustotal.com/api/v3/domains/", i.IOCRaw, "https://www.virustotal.com/gui/domain/")
	case "ip":
		enrichVTGeneric(ctx, c, apiKey, i, "https://www.virustotal.com/api/v3/ip_addresses/", i.IOCRaw, "https://www.virustotal.com/gui/ip-address/")
	case "url":
		enrichVTURL(ctx, c, apiKey, i)
	default:
		return
	}
}

func enrichVTGeneric(ctx context.Context, c *http.Client, apiKey string, i *IOC, endpoint, id, linkPrefix string) {
	i.VTLink = linkPrefix + id
	req, _ := http.NewRequestWithContext(ctx, "GET", endpoint+id, nil)
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("User-Agent", "ioc-daily/1.0")

	resp, err := c.Do(req)
	if err != nil {
		fmt.Printf("  [VT] Baglanti hatasi %s (%s): %v\n", i.IOCType, truncateIOC(i.IOCRaw, 40), err)
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		// 404 = VT'de yok (beklenen). Sadece gerçek hataları logla (429, 401, 500 vb.)
		if resp.StatusCode != 404 {
			fmt.Printf("  [VT] HTTP %d %s (%s)\n", resp.StatusCode, i.IOCType, truncateIOC(i.IOCRaw, 40))
		}
		return
	}
	parseVTResponse(b, i)
}

func enrichVTFile(ctx context.Context, c *http.Client, apiKey string, i *IOC) {
	endpoint := "https://www.virustotal.com/api/v3/files/"
	id := i.IOCRaw
	i.VTLink = "https://www.virustotal.com/gui/file/" + id
	req, _ := http.NewRequestWithContext(ctx, "GET", endpoint+id, nil)
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("User-Agent", "ioc-daily/1.0")

	resp, err := c.Do(req)
	if err != nil {
		fmt.Printf("  [VT] Baglanti hatasi hash (%s): %v\n", truncateIOC(id, 40), err)
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		if resp.StatusCode != 404 {
			fmt.Printf("  [VT] HTTP %d hash (%s)\n", resp.StatusCode, truncateIOC(id, 40))
		}
		return
	}
	parseVTResponse(b, i)
}

// enrichVTURL: Önce GET /urls/{base64id}. 404 ise POST /urls ile tarama başlat, sonra GET /analyses/{id}
func enrichVTURL(ctx context.Context, c *http.Client, apiKey string, i *IOC) {
	id := vtURLID(i.IOCRaw)
	i.VTLink = "https://www.virustotal.com/gui/url/" + id

	req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.virustotal.com/api/v3/urls/"+id, nil)
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("User-Agent", "ioc-daily/1.0")

	resp, err := c.Do(req)
	if err != nil {
		fmt.Printf("  [VT] Baglanti hatasi url (%s): %v\n", truncateIOC(i.IOCRaw, 40), err)
		return
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode == 200 {
		parseVTResponse(b, i)
		return
	}

	// 404: URL VT'de yok. POST /urls ile tarama başlat, sonra GET /analyses/{id}
	if resp.StatusCode != 404 {
		fmt.Printf("  [VT] HTTP %d url (%s)\n", resp.StatusCode, truncateIOC(i.IOCRaw, 40))
		return
	}

	form := url.Values{}
	form.Set("url", i.IOCRaw)
	preq, _ := http.NewRequestWithContext(ctx, "POST", "https://www.virustotal.com/api/v3/urls", strings.NewReader(form.Encode()))
	preq.Header.Set("x-apikey", apiKey)
	preq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	preq.Header.Set("User-Agent", "ioc-daily/1.0")

	presp, err := c.Do(preq)
	if err != nil {
		fmt.Printf("  [VT] POST url baglanti hatasi (%s): %v\n", truncateIOC(i.IOCRaw, 40), err)
		return
	}
	pb, _ := io.ReadAll(presp.Body)
	presp.Body.Close()
	if presp.StatusCode != 200 {
		fmt.Printf("  [VT] POST url HTTP %d (%s)\n", presp.StatusCode, truncateIOC(i.IOCRaw, 40))
		return
	}

	var pdata map[string]any
	if json.Unmarshal(pb, &pdata) != nil {
		return
	}
	data, _ := pdata["data"].(map[string]any)
	analysisID, _ := data["id"].(string)
	if analysisID == "" {
		return
	}

	time.Sleep(3 * time.Second) // VT tarama için kısa bekleme

	areq, _ := http.NewRequestWithContext(ctx, "GET", "https://www.virustotal.com/api/v3/analyses/"+analysisID, nil)
	areq.Header.Set("x-apikey", apiKey)
	areq.Header.Set("User-Agent", "ioc-daily/1.0")

	aresp, err := c.Do(areq)
	if err != nil {
		fmt.Printf("  [VT] Analysis baglanti hatasi (%s): %v\n", truncateIOC(i.IOCRaw, 40), err)
		return
	}
	ab, _ := io.ReadAll(aresp.Body)
	aresp.Body.Close()
	if aresp.StatusCode != 200 {
		fmt.Printf("  [VT] Analysis HTTP %d (%s)\n", aresp.StatusCode, truncateIOC(i.IOCRaw, 40))
		return
	}

	parseVTAnalysisResponse(ab, i)
}

func parseVTResponse(b []byte, i *IOC) {
	var raw map[string]any
	if json.Unmarshal(b, &raw) != nil {
		return
	}
	data, _ := raw["data"].(map[string]any)
	attr, _ := data["attributes"].(map[string]any)
	stats, _ := attr["last_analysis_stats"].(map[string]any)
	rep := toFloat(attr["reputation"])
	i.VTMalicious = int(toFloat(stats["malicious"]))
	i.VTSuspicious = int(toFloat(stats["suspicious"]))
	i.VTUndetected = int(toFloat(stats["undetected"]))

	// Toplam tarayan sayisini bul
	total := 0
	if stats != nil {
		for _, v := range stats {
			total += int(toFloat(v))
		}
	}
	i.VTTotal = total
	i.VTReputation = int(rep)
}

func parseVTAnalysisResponse(b []byte, i *IOC) {
	var raw map[string]any
	if json.Unmarshal(b, &raw) != nil {
		return
	}
	data, _ := raw["data"].(map[string]any)
	attr, _ := data["attributes"].(map[string]any)
	stats, _ := attr["stats"].(map[string]any)
	if stats == nil {
		return
	}
	i.VTMalicious = int(toFloat(stats["malicious"]))
	i.VTSuspicious = int(toFloat(stats["suspicious"]))
	i.VTUndetected = int(toFloat(stats["undetected"]))

	total := 0
	for _, v := range stats {
		total += int(toFloat(v))
	}
	i.VTTotal = total
}

func vtURLID(u string) string {
	// base64url without padding
	return base64.RawURLEncoding.EncodeToString([]byte(u))
}

// AbuseIPDB v2: /api/v2/check?ipAddress=...&maxAgeInDays=...
func enrichWithAbuseIPDB(ctx context.Context, c *http.Client, apiKey string, i *IOC) {
	if i.IOCType != "ip" {
		return
	}
	ip := strings.TrimSpace(i.IOCRaw)
	if net.ParseIP(ip) == nil {
		return
	}

	q := url.Values{}
	q.Set("ipAddress", ip)
	q.Set("maxAgeInDays", "90")
	checkURL := "https://api.abuseipdb.com/api/v2/check?" + q.Encode()

	req, _ := http.NewRequestWithContext(ctx, "GET", checkURL, nil)
	req.Header.Set("Key", apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ioc-daily/1.0")

	resp, err := c.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return
	}

	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return
	}

	data, _ := raw["data"].(map[string]any)
	i.AbuseIPDBScore = int(toFloat(data["abuseConfidenceScore"]))
	i.AbuseIPDBTotalReports = int(toFloat(data["totalReports"]))
}

/* -------------------- NORMALIZE / DETECT -------------------- */

func detectType(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "\"'")
	if s == "" {
		return ""
	}
	if reURL.MatchString(s) {
		return "url"
	}
	if reHash.MatchString(s) {
		return "hash"
	}
	if ip := net.ParseIP(s); ip != nil {
		return "ip"
	}
	if reDom.MatchString(strings.ToLower(s)) {
		return "domain"
	}
	return ""
}

func toFloat(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case string:
		if f, err := strconv.ParseFloat(t, 64); err == nil {
			return f
		}
		return 0
	default:
		return 0
	}
}

/* -------------------- CSV -------------------- */

func openOrCreateCSV(path string) (*os.File, map[string]bool, error) {
	seen := map[string]bool{}
	var f *os.File
	var err error

	headers := []string{
		"date_utc", "source", "ioc", "ioc_type", "first_seen", "tags",
		"vt_score", "vt_malicious", "vt_suspicious", "vt_reputation",
		"abuseipdb_score", "abuseipdb_total_reports", "vt_link",
	}

	if _, errStat := os.Stat(path); os.IsNotExist(errStat) {
		f, err = os.Create(path)
		if err != nil {
			return nil, nil, err
		}
		// Baslik satiri sonuna newline koy
		f.WriteString(strings.Join(headers, "; ") + "\n")
	} else {
		// Mevcut dosyayi oku ve seen haritasini doldur
		readFile, err := os.Open(path)
		if err == nil {
			scanner := bufio.NewScanner(readFile)
			isFirstRow := true
			for scanner.Scan() {
				if isFirstRow {
					isFirstRow = false
					continue
				}
				line := scanner.Text()
				parts := strings.Split(line, "; ")
				if len(parts) < 3 {
					// Diger ihtimal (bosluksuz separator kullanilmissa eski gorusme):
					parts = strings.Split(line, ";")
					if len(parts) < 3 {
						continue
					}
				}
				source := strings.TrimSpace(parts[1])
				ioc := strings.TrimSpace(parts[2])
				if source != "" && ioc != "" {
					seen[source+"|"+ioc] = true
				}
			}
			readFile.Close()
		}

		f, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return nil, nil, err
		}
	}

	return f, seen, nil
}

func appendRowCSV(f *os.File, i IOC) error {
	vtScore := ""
	if i.VTTotal > 0 {
		vtScore = fmt.Sprintf("%d/%d", i.VTMalicious+i.VTSuspicious, i.VTTotal)
	}

	// Tags sütununda eğer zaten noktalı virgül varsa, formatı bozmaması için virgülle değiştirelim
	safeTags := strings.ReplaceAll(i.Tags, ";", ",")

	row := []string{
		i.DateUTC, i.Source, i.IOCRaw, i.IOCType, i.FirstSeen, safeTags,
		vtScore, fmt.Sprintf("%d", i.VTMalicious), fmt.Sprintf("%d", i.VTSuspicious), fmt.Sprintf("%d", i.VTReputation),
		fmt.Sprintf("%d", i.AbuseIPDBScore), fmt.Sprintf("%d", i.AbuseIPDBTotalReports), i.VTLink,
	}

	_, err := f.WriteString(strings.Join(row, "; ") + "\n")
	return err
}

func getenv(k, def string) string {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	return v
}

func parseInt(s string, defaultVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return defaultVal
	}
	return n
}

func isDebugEnabled() bool {
	for _, k := range []string{"IOC_DEBUG", "DEBUG"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		if v == "1" || v == "true" || v == "on" || v == "yes" {
			return true
		}
	}
	return false
}

func truncateIOC(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// loadEnvFile: .env dosyası varsa KEY=value satırlarını ortam değişkenine yükler.
// .env dosyası .gitignore'da olduğu için GitHub'a yüklenmez.
func loadEnvFile() {
	for _, name := range []string{".env", ".env.local"} {
		path := name
		if !filepath.IsAbs(name) {
			if dir, err := os.Getwd(); err == nil {
				path = filepath.Join(dir, name)
			}
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.Index(line, "="); idx > 0 {
				key := strings.TrimSpace(line[:idx])
				val := strings.TrimSpace(line[idx+1:])
				val = strings.Trim(val, "\"'")
				if key != "" && os.Getenv(key) == "" {
					_ = os.Setenv(key, val)
				}
			}
		}
		_ = f.Close()
	}
}
