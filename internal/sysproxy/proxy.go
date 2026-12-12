package sysproxy

import (
	"os"
	"strings"
)

// Config задаёт адреса локальных прокси для системных настроек ОС.
type Config struct {
	HTTPAddr  string
	SOCKSAddr string
}

func isLocalMOSProxy(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "127.0.0.1:10808") ||
		strings.Contains(lower, "127.0.0.1:10809") ||
		strings.Contains(lower, "localhost:10808") ||
		strings.Contains(lower, "localhost:10809")
}

func normalizeDetectedProxy(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isLocalMOSProxy(trimmed) {
		return ""
	}

	// Формат WinINET может выглядеть как "http=10.0.0.1:3128;https=10.0.0.1:3128".
	if strings.Contains(trimmed, "=") && !strings.Contains(trimmed, "://") {
		parts := strings.Split(trimmed, ";")
		var fallback string
		for _, part := range parts {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			scheme := strings.ToLower(strings.TrimSpace(kv[0]))
			addr := strings.TrimSpace(kv[1])
			if addr == "" || isLocalMOSProxy(addr) {
				continue
			}
			if scheme == "https" || scheme == "http" {
				if !strings.Contains(addr, "://") {
					return "http://" + addr
				}
				return addr
			}
			if fallback == "" {
				fallback = addr
			}
		}
		if fallback != "" && !strings.Contains(fallback, "://") {
			return "http://" + fallback
		}
		return fallback
	}

	if !strings.Contains(trimmed, "://") {
		return "http://" + trimmed
	}
	return trimmed
}

func detectEnvUpstreamProxy() string {
	for _, key := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if norm := normalizeDetectedProxy(os.Getenv(key)); norm != "" {
			return norm
		}
	}
	return ""
}
