package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

const (
	defaultMaxSmartCandidates = 8
	defaultSmartProbeTimeout  = 5 * time.Second
)

var defaultSmartProbeURLs = []string{
	"https://www.gstatic.com/generate_204",
	"https://cp.cloudflare.com/generate_204",
}

// ConnectOptions задаёт параметры умного автоподбора рабочего узла.
type ConnectOptions struct {
	SubHost       string
	BuildOpts     sub.BuildOptions
	ExistingPings []PingResult
	MaxCandidates int
	ProbeTimeout  time.Duration
	ProbeURLs     []string
	ProbeProxyURL string

	// Вспомогательные перехватчики для модульного тестирования без реального сетевого туннеля.
	ConnectFunc func(sub.ServerNode, string, sub.BuildOptions) error
	StopFunc    func() error
	ProbeFunc   func(context.Context, string, []string) (int64, error)
}

// SmartConnectResult описывает результат успешного автоподбора узла.
type SmartConnectResult struct {
	Server   sub.ServerNode `json:"server"`
	RTTMs    int64          `json:"rttMs"`
	Attempts int            `json:"attempts"`
	Checked  int            `json:"checked"`
	Pings    []PingResult   `json:"pings,omitempty"`
}

// PickAndConnectBest выбирает до 8 разнообразных кандидатов, последовательно проверяет
// реальный HTTPS-трафик через локальный прокси и оставляет Xray подключённым к первому рабочему узлу.
func (m *Manager) PickAndConnectBest(ctx context.Context, servers []sub.ServerNode, opts ConnectOptions) (*SmartConnectResult, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("список серверов пуст. Сначала загрузите подписку или файл .mosvpn")
	}

	maxCand := opts.MaxCandidates
	if maxCand <= 0 {
		maxCand = defaultMaxSmartCandidates
	}
	probeTimeout := opts.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = defaultSmartProbeTimeout
	}
	probeURLs := opts.ProbeURLs
	if len(probeURLs) == 0 {
		probeURLs = defaultSmartProbeURLs
	}
	probeProxyURL := strings.TrimSpace(opts.ProbeProxyURL)
	if probeProxyURL == "" {
		probeProxyURL = fmt.Sprintf("http://%s:%d", sub.HTTPProxyAddr, sub.HTTPProxyPort)
	}

	connectFn := opts.ConnectFunc
	if connectFn == nil {
		connectFn = m.StartWithOptions
	}
	stopFn := opts.StopFunc
	if stopFn == nil {
		stopFn = m.Stop
	}
	probeFn := opts.ProbeFunc
	if probeFn == nil {
		probeFn = probeHTTPSViaProxy
	}

	pings := opts.ExistingPings
	if len(pings) == 0 && strings.TrimSpace(opts.BuildOpts.UpstreamProxy) == "" {
		pingCtx, pingCancel := context.WithTimeout(ctx, 8*time.Second)
		pings = MeasureLatency(pingCtx, servers)
		pingCancel()

		reachable := 0
		for _, p := range pings {
			if p.Reachable {
				reachable++
			}
		}
		m.AddLog("info", fmt.Sprintf("Автоподбор: быстрая TCP-проверка — доступно %d из %d узлов", reachable, len(servers)))
	}

	candidates := SelectDiverseCandidates(servers, pings, maxCand)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("не удалось отобрать кандидатов для автоподбора")
	}

	m.AddLog("info", fmt.Sprintf("Автоподбор: отобрано %d разнообразных узлов, начинаем проверку реального трафика...", len(candidates)))

	for idx, cand := range candidates {
		if ctx.Err() != nil {
			_ = stopFn()
			return nil, fmt.Errorf("автоподбор отменён")
		}

		attempt := idx + 1
		m.AddLog("info", fmt.Sprintf("Автоподбор (%d/%d): пробуем «%s» (%s/%s)...",
			attempt, len(candidates), cand.Name, strings.ToUpper(cand.Protocol), strings.ToUpper(cand.Security)))

		if err := connectFn(cand, opts.SubHost, opts.BuildOpts); err != nil {
			m.AddLog("warn", fmt.Sprintf("Автоподбор: не удалось запустить «%s»: %v", cand.Name, err))
			continue
		}

		probeCtx, probeCancel := context.WithTimeout(ctx, probeTimeout)
		rttMs, probeErr := probeFn(probeCtx, probeProxyURL, probeURLs)
		probeCancel()
		if probeErr == nil {
			m.AddLog("info", fmt.Sprintf("Автоподбор успешен: «%s» отвечает по HTTPS за %d мс", cand.Name, rttMs))
			return &SmartConnectResult{
				Server:   cand,
				RTTMs:    rttMs,
				Attempts: attempt,
				Checked:  len(candidates),
				Pings:    pings,
			}, nil
		}

		m.AddLog("warn", fmt.Sprintf("Автоподбор: узел «%s» не прошёл проверку (%v)", cand.Name, probeErr))
	}

	_ = stopFn()
	errMsg := fmt.Sprintf("Не удалось найти рабочий узел среди %d проверенных вариантов. Запустите «Диагностика сети» в разделе «Логи» или проверьте настройки школьного HTTP-прокси.", len(candidates))
	m.AddLog("error", errMsg)
	return nil, fmt.Errorf("%s", errMsg)
}

// SelectDiverseCandidates отбирает до limit лучших и разнообразных узлов по протоколу, транспорту и подсети.
func SelectDiverseCandidates(servers []sub.ServerNode, pings []PingResult, limit int) []sub.ServerNode {
	if limit <= 0 || len(servers) == 0 {
		return nil
	}
	if limit > len(servers) {
		limit = len(servers)
	}

	pingMap := make(map[string]PingResult, len(pings))
	for _, p := range pings {
		pingMap[p.ServerID] = p
	}

	type rankedNode struct {
		srv       sub.ServerNode
		origIdx   int
		bucket    string
		hostGroup string
		region    string
		reachable bool
		knownPing bool
		latencyMs int64
	}

	ranked := make([]rankedNode, 0, len(servers))
	for i, s := range servers {
		p, ok := pingMap[s.ID]
		ranked = append(ranked, rankedNode{
			srv:       s,
			origIdx:   i,
			bucket:    candidateBucket(s),
			hostGroup: candidateHostGroup(s.Host),
			region:    candidateRegionHint(s.Name),
			reachable: ok && p.Reachable,
			knownPing: ok,
			latencyMs: p.LatencyMs,
		})
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		ra := pingRank(a.knownPing, a.reachable)
		rb := pingRank(b.knownPing, b.reachable)
		if ra != rb {
			return ra < rb
		}
		if a.reachable && b.reachable && a.latencyMs != b.latencyMs {
			return a.latencyMs < b.latencyMs
		}
		return a.origIdx < b.origIdx
	})

	bucketOrder := []string{"reality", "grpc-tls", "ws-tls", "xhttp", "httpupgrade", "tcp-tls", "other"}
	buckets := make(map[string][]rankedNode, len(bucketOrder))
	for _, item := range ranked {
		buckets[item.bucket] = append(buckets[item.bucket], item)
	}

	selected := make([]sub.ServerNode, 0, limit)
	usedID := make(map[int]bool, limit)
	usedHostGroup := make(map[string]bool, limit)
	usedRegion := make(map[string]bool, limit)

	// Проход 1: чередуем типы протоколов/транспортов с разными подсетями и регионами.
	madeProgress := true
	for len(selected) < limit && madeProgress {
		madeProgress = false
		for _, bName := range bucketOrder {
			if len(selected) >= limit {
				break
			}
			list := buckets[bName]
			pickIdx := -1
			for i, item := range list {
				if usedID[item.origIdx] {
					continue
				}
				if !usedHostGroup[item.hostGroup] && (item.region == "" || !usedRegion[item.region]) {
					pickIdx = i
					break
				}
			}
			if pickIdx == -1 {
				for i, item := range list {
					if !usedID[item.origIdx] && !usedHostGroup[item.hostGroup] {
						pickIdx = i
						break
					}
				}
			}
			if pickIdx != -1 {
				chosen := list[pickIdx]
				usedID[chosen.origIdx] = true
				usedHostGroup[chosen.hostGroup] = true
				if chosen.region != "" {
					usedRegion[chosen.region] = true
				}
				selected = append(selected, chosen.srv)
				madeProgress = true
			}
		}
	}

	// Проход 2: добираем лучшие оставшиеся узлы из разных протоколов (даже если подсеть совпала).
	madeProgress = true
	for len(selected) < limit && madeProgress {
		madeProgress = false
		for _, bName := range bucketOrder {
			if len(selected) >= limit {
				break
			}
			for _, item := range buckets[bName] {
				if !usedID[item.origIdx] {
					usedID[item.origIdx] = true
					selected = append(selected, item.srv)
					madeProgress = true
					break
				}
			}
		}
	}

	// Проход 3: добиваем до limit в порядке рейтинга на случай нестандартных бакетов.
	for _, item := range ranked {
		if len(selected) >= limit {
			break
		}
		if !usedID[item.origIdx] {
			usedID[item.origIdx] = true
			selected = append(selected, item.srv)
		}
	}

	return selected
}

func pingRank(known, reachable bool) int {
	if known && reachable {
		return 0
	}
	if !known {
		return 1
	}
	return 2
}

func candidateBucket(s sub.ServerNode) string {
	sec := strings.ToLower(strings.TrimSpace(s.Security))
	netType := strings.ToLower(strings.TrimSpace(s.Network))
	if sec == "reality" {
		return "reality"
	}
	if sec == "tls" {
		switch netType {
		case "grpc":
			return "grpc-tls"
		case "ws":
			return "ws-tls"
		case "xhttp":
			return "xhttp"
		case "httpupgrade":
			return "httpupgrade"
		default:
			return "tcp-tls"
		}
	}
	if netType == "xhttp" {
		return "xhttp"
	}
	return "other"
}

func candidateHostGroup(host string) string {
	clean := strings.ToLower(strings.TrimSpace(host))
	if ip := net.ParseIP(clean); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
		}
		return ip.String()
	}
	return clean
}

func candidateRegionHint(name string) string {
	fields := strings.Fields(strings.TrimSpace(name))
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

func probeHTTPSViaProxy(ctx context.Context, proxyURL string, probeURLs []string) (int64, error) {
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		return 0, fmt.Errorf("некорректный локальный прокси: %w", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(parsedProxy),
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 4 * time.Second,
		},
	}

	var lastErr error
	for _, targetURL := range probeURLs {
		if ctx.Err() != nil {
			break
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if reqErr != nil {
			lastErr = reqErr
			continue
		}
		start := time.Now()
		resp, doErr := client.Do(req)
		elapsed := time.Since(start).Milliseconds()
		if doErr != nil {
			lastErr = doErr
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if elapsed < 1 {
				elapsed = 1
			}
			return elapsed, nil
		}
		lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("таймаут HTTPS-проверки")
	}
	return 0, lastErr
}
