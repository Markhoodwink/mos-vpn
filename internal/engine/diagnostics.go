package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

// DiagCheck описывает результат отдельной проверки сетевой диагностики.
type DiagCheck struct {
	OK        bool   `json:"ok"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	LatencyMs int64  `json:"latencyMs,omitempty"`
}

// DiagnosticsReport содержит структурированный и текстовый отчёт диагностики сети (без секретов).
type DiagnosticsReport struct {
	Timestamp         string    `json:"timestamp"`
	DirectInternet    DiagCheck `json:"directInternet"`
	SubscriptionHost  string    `json:"subscriptionHost"`
	SubscriptionReach DiagCheck `json:"subscriptionReach"`
	HTTPPort10809     DiagCheck `json:"httpPort10809"`
	SOCKSPort10808    DiagCheck `json:"socksPort10808"`
	DetectedUpstream  string    `json:"detectedUpstream"`
	Browsers          []string  `json:"browsers"`
	OS                string    `json:"os"`
	WorkDir           string    `json:"workDir"`
	Summary           string    `json:"summary"`
}

// ExtractSafeHost извлекает только имя хоста и порт из URL, никогда не возвращая токен или путь.
func ExtractSafeHost(rawURL string) (host string, port string) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", ""
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", ""
	}
	host = strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", ""
	}
	port = strings.TrimSpace(u.Port())
	if port == "" {
		if strings.EqualFold(u.Scheme, "http") {
			port = "80"
		} else {
			port = "443"
		}
	}
	return host, port
}

// RedactProxyURL удаляет логин и пароль из URL прокси перед выводом в отчёт и логи.
func RedactProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" {
		return trimmed
	}
	u.User = nil
	u.Path = ""
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// RunDiagnostics выполняет параллельную диагностику школьной сети не дольше 4 секунд.
func RunDiagnostics(subURL string, detectedUpstream string, detectedBrowsers []string) DiagnosticsReport {
	ctx, cancel := context.WithTimeout(context.Background(), 3800*time.Millisecond)
	defer cancel()

	subHost, subPort := ExtractSafeHost(subURL)
	wd, err := os.Getwd()
	if err != nil {
		wd = "не определён"
	}

	browsersCopy := make([]string, len(detectedBrowsers))
	copy(browsersCopy, detectedBrowsers)

	report := DiagnosticsReport{
		Timestamp:        time.Now().Format("15:04:05"),
		SubscriptionHost: subHost,
		DetectedUpstream: RedactProxyURL(detectUpstreamFallback(detectedUpstream)),
		Browsers:         browsersCopy,
		OS:               runtime.GOOS + "/" + runtime.GOARCH,
		WorkDir:          wd,
	}

	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		report.DirectInternet = checkDirectInternet(ctx)
	}()

	go func() {
		defer wg.Done()
		report.SubscriptionReach = checkSubscriptionHost(ctx, subHost, subPort)
	}()

	go func() {
		defer wg.Done()
		report.HTTPPort10809 = checkLocalPort(ctx, sub.HTTPProxyAddr, sub.HTTPProxyPort)
	}()

	go func() {
		defer wg.Done()
		report.SOCKSPort10808 = checkLocalPort(ctx, sub.SOCKSProxyAddr, sub.SOCKSProxyPort)
	}()

	wg.Wait()
	report.Summary = FormatDiagnosticsSummary(report)
	return report
}

// FormatDiagnosticsSummary собирает чистый 6-8-строчный русский отчёт без секретных URL и паролей.
func FormatDiagnosticsSummary(r DiagnosticsReport) string {
	subLine := "не задана"
	if r.SubscriptionHost != "" {
		subLine = fmt.Sprintf("%s — %s (%s)", r.SubscriptionHost, r.SubscriptionReach.Status, r.SubscriptionReach.Detail)
	}

	upstreamLine := "не обнаружен"
	if r.DetectedUpstream != "" {
		upstreamLine = r.DetectedUpstream
	}

	browsersLine := "не найдены"
	if len(r.Browsers) > 0 {
		browsersLine = strings.Join(r.Browsers, ", ")
	}

	lines := []string{
		fmt.Sprintf("MOS-VPN Диагностика сети (%s):", r.Timestamp),
		fmt.Sprintf("• Прямой интернет: %s (%s)", r.DirectInternet.Status, r.DirectInternet.Detail),
		fmt.Sprintf("• Хост подписки: %s", subLine),
		fmt.Sprintf("• Локальные порты: HTTP 10809 (%s), SOCKS5 10808 (%s)", r.HTTPPort10809.Status, r.SOCKSPort10808.Status),
		fmt.Sprintf("• Системный прокси-шлюз: %s", upstreamLine),
		fmt.Sprintf("• Браузеры: %s", browsersLine),
		fmt.Sprintf("• Среда: %s | Каталог: %s", r.OS, r.WorkDir),
	}
	return strings.Join(lines, "\n")
}

func checkDirectInternet(ctx context.Context) DiagCheck {
	probeCtx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 2500 * time.Millisecond,
		},
	}

	targets := []string{
		"https://www.gstatic.com/generate_204",
		"https://cp.cloudflare.com/generate_204",
	}

	var lastErr error
	for _, target := range targets {
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = err
			continue
		}
		start := time.Now()
		resp, err := client.Do(req)
		elapsed := time.Since(start).Milliseconds()
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			if elapsed < 1 {
				elapsed = 1
			}
			return DiagCheck{
				OK:        true,
				Status:    "доступен",
				Detail:    fmt.Sprintf("HTTPS %d мс", elapsed),
				LatencyMs: elapsed,
			}
		}
		lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	detail := "нет ответа (возможен школьный прокси или блокировка)"
	if lastErr != nil {
		detail = fmt.Sprintf("ошибка: %v", lastErr)
	}
	return DiagCheck{
		OK:     false,
		Status: "недоступен",
		Detail: detail,
	}
}

func checkSubscriptionHost(ctx context.Context, host, port string) DiagCheck {
	if host == "" {
		return DiagCheck{
			OK:     false,
			Status: "не задан",
			Detail: "подписка не загружена",
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3000*time.Millisecond)
	defer cancel()

	start := time.Now()
	var d net.Dialer
	conn, err := d.DialContext(probeCtx, "tcp", net.JoinHostPort(host, port))
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return DiagCheck{
			OK:     false,
			Status: "недоступен",
			Detail: "используйте сейф .mosvpn",
		}
	}
	_ = conn.Close()
	if elapsed < 1 {
		elapsed = 1
	}
	return DiagCheck{
		OK:        true,
		Status:    "доступен",
		Detail:    fmt.Sprintf("TCP %d мс", elapsed),
		LatencyMs: elapsed,
	}
}

func checkLocalPort(ctx context.Context, host string, port int) DiagCheck {
	probeCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(probeCtx, "tcp", fmt.Sprintf("%s:%d", host, port))
	if err == nil {
		_ = conn.Close()
		return DiagCheck{
			OK:     true,
			Status: "активен / занят",
			Detail: "порт слушается",
		}
	}
	return DiagCheck{
		OK:     true,
		Status: "свободен",
		Detail: "готов к запуску",
	}
}

func detectUpstreamFallback(detected string) string {
	if strings.TrimSpace(detected) != "" {
		return detected
	}
	for _, key := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		val := strings.TrimSpace(os.Getenv(key))
		if val == "" {
			continue
		}
		if strings.Contains(val, "127.0.0.1:10808") || strings.Contains(val, "127.0.0.1:10809") ||
			strings.Contains(val, "localhost:10808") || strings.Contains(val, "localhost:10809") {
			continue
		}
		return val
	}
	return ""
}
