package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IPInfo содержит информацию о внешнем IP-адресе через локальный VPN-прокси.
type IPInfo struct {
	IP       string `json:"ip"`
	Country  string `json:"country"`
	City     string `json:"city,omitempty"`
	ISP      string `json:"isp,omitempty"`
	ViaProxy string `json:"viaProxy"`
}

// CheckExternalIP определяет внешний IP и страну через указанный HTTP-прокси.
func CheckExternalIP(ctx context.Context, proxyURL string) (IPInfo, error) {
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		return IPInfo{}, fmt.Errorf("некорректный адрес прокси: %w", err)
	}

	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(parsedProxy),
		},
	}

	providers := []func(context.Context, *http.Client, string) (IPInfo, error){
		queryIPWhoIs,
		queryIPify,
		queryIfconfigMe,
	}

	var lastErr error
	for _, fn := range providers {
		pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		info, err := fn(pCtx, client, proxyURL)
		cancel()
		if err == nil {
			return info, nil
		}
		lastErr = err
	}

	return IPInfo{}, classifyProxyError(lastErr)
}

func classifyProxyError(err error) error {
	if err == nil {
		return fmt.Errorf("не удалось проверить внешний IP через прокси")
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "wsarecv") ||
		strings.Contains(lower, "forcibly closed") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "eof"):
		return fmt.Errorf("туннель сбросил соединение при проверке IP (проверьте «Логи» и настройки TLS/Reality узла): %w", err)
	case strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "deadline exceeded"):
		return fmt.Errorf("превышено время ожидания ответа через прокси (8 сек): узел недоступен или слишком медленный: %w", err)
	default:
		return fmt.Errorf("не удалось проверить внешний IP через прокси: %w", err)
	}
}

func queryIPWhoIs(ctx context.Context, client *http.Client, proxyURL string) (IPInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/?lang=ru", nil)
	if err != nil {
		return IPInfo{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return IPInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return IPInfo{}, fmt.Errorf("код ответа %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return IPInfo{}, err
	}

	var payload struct {
		Success    bool   `json:"success"`
		IP         string `json:"ip"`
		Country    string `json:"country"`
		City       string `json:"city"`
		Connection struct {
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return IPInfo{}, err
	}
	if !payload.Success || strings.TrimSpace(payload.IP) == "" {
		return IPInfo{}, fmt.Errorf("сервис ipwho.is не вернул IP")
	}

	return IPInfo{
		IP:       payload.IP,
		Country:  payload.Country,
		City:     payload.City,
		ISP:      payload.Connection.ISP,
		ViaProxy: proxyURL,
	}, nil
}

func queryIPify(ctx context.Context, client *http.Client, proxyURL string) (IPInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org?format=json", nil)
	if err != nil {
		return IPInfo{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return IPInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return IPInfo{}, fmt.Errorf("код ответа %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return IPInfo{}, err
	}

	var payload struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return IPInfo{}, err
	}
	if strings.TrimSpace(payload.IP) == "" {
		return IPInfo{}, fmt.Errorf("ipify вернул пустой IP")
	}

	return IPInfo{
		IP:       payload.IP,
		Country:  "Не определена",
		ViaProxy: proxyURL,
	}, nil
}

func queryIfconfigMe(ctx context.Context, client *http.Client, proxyURL string) (IPInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ifconfig.me/ip", nil)
	if err != nil {
		return IPInfo{}, err
	}
	req.Header.Set("User-Agent", "curl/8.0")
	resp, err := client.Do(req)
	if err != nil {
		return IPInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return IPInfo{}, fmt.Errorf("код ответа %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return IPInfo{}, err
	}
	ip := strings.TrimSpace(string(body))
	if ip == "" {
		return IPInfo{}, fmt.Errorf("ifconfig.me вернул пустой IP")
	}

	return IPInfo{
		IP:       ip,
		Country:  "Не определена",
		ViaProxy: proxyURL,
	}, nil
}
