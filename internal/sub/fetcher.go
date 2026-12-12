package sub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const fetchTimeout = 15 * time.Second

// FetchSubscription загружает содержимое подписки по HTTP/HTTPS с перебором User-Agent.
func FetchSubscription(ctx context.Context, rawURL string) (body string, subHost string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", "", fmt.Errorf("укажите ссылку подписки или ключ")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "happ://crypt") {
		return "", "", ErrHappEncrypted
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("некорректная ссылка подписки")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("поддерживаются только ссылки http:// и https://")
	}

	client := &http.Client{
		Timeout: fetchTimeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}

	userAgents := []string{
		"v2rayNG/1.8.5",
		"Happ/1.0",
		"",
	}

	var lastErr error
	for _, ua := range userAgents {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, trimmed, nil)
		if reqErr != nil {
			return "", "", fmt.Errorf("ошибка формирования запроса подписки")
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		req.Header.Set("Accept", "*/*")

		resp, doErr := client.Do(req)
		if doErr != nil {
			var urlErr *url.Error
			if errors.As(doErr, &urlErr) && urlErr.Err != nil {
				lastErr = fmt.Errorf("не удалось подключиться к серверу подписки (%s): %v", u.Hostname(), urlErr.Err)
			} else {
				lastErr = fmt.Errorf("не удалось подключиться к серверу подписки (%s)", u.Hostname())
			}
			continue
		}

		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("ошибка чтения ответа подписки: %w", readErr)
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("сервер подписки вернул код %d", resp.StatusCode)
			continue
		}

		content := strings.TrimSpace(string(data))
		if content == "" {
			lastErr = fmt.Errorf("сервер подписки вернул пустой ответ")
			continue
		}

		if strings.HasPrefix(strings.ToLower(content), "happ://crypt") {
			return "", "", ErrHappEncrypted
		}

		return content, u.Hostname(), nil
	}

	if lastErr != nil {
		return "", "", lastErr
	}
	return "", "", fmt.Errorf("не удалось загрузить подписку")
}
