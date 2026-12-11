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
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(parsedProxy),
		},
	}

	// Сначала пробуем ipwho.is — отдаёт IP, страну, город и провайдера.
	if info, err := queryIPWhoIs(ctx, client, proxyURL); err == nil {
		return info, nil
	}

	// Резервный вариант — api.ipify.org.
	if info, err := queryIPify(ctx, client, proxyURL); err == nil {
		return info, nil
	} else {
		return IPInfo{}, fmt.Errorf("не удалось проверить внешний IP через прокси: %w", err)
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
