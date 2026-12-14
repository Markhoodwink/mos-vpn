package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

func TestSelectDiverseCandidates(t *testing.T) {
	servers := []sub.ServerNode{
		{ID: "r1", Name: "DE-1 Reality", Protocol: "vless", Host: "198.51.100.1", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "r2", Name: "DE-2 Reality", Protocol: "vless", Host: "198.51.100.2", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "r3", Name: "FI-1 Reality", Protocol: "vless", Host: "203.0.113.10", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "g1", Name: "NL-1 gRPC", Protocol: "vless", Host: "192.0.2.10", Port: 443, Network: "grpc", Security: "tls"},
		{ID: "g2", Name: "NL-2 gRPC", Protocol: "trojan", Host: "192.0.2.11", Port: 443, Network: "grpc", Security: "tls"},
		{ID: "w1", Name: "PL-1 WS", Protocol: "vless", Host: "198.18.0.5", Port: 443, Network: "ws", Security: "tls"},
		{ID: "w2", Name: "US-1 WS", Protocol: "vmess", Host: "198.19.0.5", Port: 443, Network: "ws", Security: "tls"},
		{ID: "x1", Name: "FR-1 XHTTP", Protocol: "vless", Host: "198.20.0.5", Port: 443, Network: "xhttp", Security: "tls"},
		{ID: "t1", Name: "LV-1 TCP-TLS", Protocol: "trojan", Host: "198.21.0.5", Port: 443, Network: "tcp", Security: "tls"},
		{ID: "o1", Name: "UK-1 SS", Protocol: "ss", Host: "198.22.0.5", Port: 8388},
		{ID: "r4", Name: "DE-3 Reality", Protocol: "vless", Host: "198.51.100.3", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "r5", Name: "DE-4 Reality", Protocol: "vless", Host: "198.51.100.4", Port: 443, Network: "tcp", Security: "reality"},
	}

	pings := []PingResult{
		{ServerID: "r1", Reachable: true, LatencyMs: 15},
		{ServerID: "r2", Reachable: true, LatencyMs: 18},
		{ServerID: "r3", Reachable: true, LatencyMs: 25},
		{ServerID: "g1", Reachable: true, LatencyMs: 30},
		{ServerID: "g2", Reachable: true, LatencyMs: 35},
		{ServerID: "w1", Reachable: true, LatencyMs: 40},
		{ServerID: "w2", Reachable: true, LatencyMs: 45},
		{ServerID: "x1", Reachable: true, LatencyMs: 50},
		{ServerID: "t1", Reachable: true, LatencyMs: 55},
		{ServerID: "o1", Reachable: true, LatencyMs: 60},
		{ServerID: "r4", Reachable: true, LatencyMs: 20},
		{ServerID: "r5", Reachable: true, LatencyMs: 22},
	}

	got := SelectDiverseCandidates(servers, pings, nil, 8)
	if len(got) != 8 {
		t.Fatalf("expected 8 candidates, got %d", len(got))
	}

	buckets := make(map[string]bool)
	hostGroups := make(map[string]bool)
	for _, s := range got {
		buckets[candidateBucket(s)] = true
		hostGroups[candidateHostGroup(s.Host)] = true
	}
	if len(buckets) < 5 {
		t.Fatalf("expected diverse protocols/transports (>=5 buckets), got %v", buckets)
	}
	if len(hostGroups) < 7 {
		t.Fatalf("expected diverse subnets/hosts (>=7 groups), got %v", hostGroups)
	}
}

func TestIsRussianNode(t *testing.T) {
	positive := []string{
		"🇷🇺 0.5X - LTE №67 - Москва",
		"Россия, Москва #3",
		"Moscow Direct",
		"Санкт-Петербург VLESS",
		"СПб #2",
		"Saint Petersburg #1",
		"St. Petersburg Direct",
		"Novosibirsk Relay",
		"Kazan Node",
		"Ekaterinburg Fast",
		"[RU] Fast Node",
		"LTE-RU-01",
		"ru_node",
	}
	for _, name := range positive {
		if !IsRussianNode(sub.ServerNode{Name: name}) {
			t.Fatalf("expected IsRussianNode(%q) == true", name)
		}
	}

	negative := []string{
		"🇳🇴 0.5X - Норвегия",
		"🇵🇪 Peru",
		"🇧🇳 Brunei",
		"🇩🇪 Germany",
		"🇫🇮 Finland Reality",
		"NL-1 gRPC",
		"Forum Trust Node",
	}
	for _, name := range negative {
		if IsRussianNode(sub.ServerNode{Name: name}) {
			t.Fatalf("expected IsRussianNode(%q) == false", name)
		}
	}
}

func TestSelectDiverseCandidatesForeignFavoritesAndRelayPorts(t *testing.T) {
	servers := []sub.ServerNode{
		// Российские узлы с минимальным пингом — должны быть полностью исключены.
		{ID: "ru1", Name: "🇷🇺 0.5X - LTE №67 - Москва", Protocol: "vless", Host: "185.10.10.1", Port: 2053, Network: "grpc", Security: "tls"},
		{ID: "ru2", Name: "Россия, Москва #3", Protocol: "vless", Host: "185.10.11.2", Port: 443, Network: "tcp", Security: "reality"},
		// Быстрые прямые :443 узлы разных протоколов.
		{ID: "de1", Name: "🇩🇪 Germany Reality 1", Protocol: "vless", Host: "198.51.100.1", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "fi1", Name: "🇫🇮 Finland Reality 1", Protocol: "vless", Host: "198.51.101.1", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "nl1", Name: "🇳🇱 Netherlands gRPC", Protocol: "vless", Host: "198.51.102.1", Port: 443, Network: "grpc", Security: "tls"},
		{ID: "pl1", Name: "🇵🇱 Poland WS", Protocol: "vless", Host: "198.51.103.1", Port: 443, Network: "ws", Security: "tls"},
		{ID: "fr1", Name: "🇫🇷 France xHTTP", Protocol: "vless", Host: "198.51.104.1", Port: 443, Network: "xhttp", Security: "tls"},
		{ID: "us1", Name: "🇺🇸 USA TCP-TLS", Protocol: "trojan", Host: "198.51.105.1", Port: 443, Network: "tcp", Security: "tls"},
		// Зарубежные релейные / не-443 узлы (более высокий пинг, но критически важны в школьной сети).
		{ID: "no1", Name: "🇳🇴 0.5X - LTE №35 - Норвегия", Protocol: "vless", Host: "203.0.113.10", Port: 2053, Network: "grpc", Security: "tls"},
		{ID: "se1", Name: "🇸🇪 0.5X - LTE №12 - Швеция", Protocol: "vless", Host: "203.0.113.20", Port: 8443, Network: "tcp", Security: "reality"},
		{ID: "lv1", Name: "🇱🇻 Latvia Relay WS", Protocol: "vless", Host: "203.0.113.30", Port: 2087, Network: "ws", Security: "tls"},
		// Избранные зарубежные узлы (в т.ч. один недоступный и 4-й, чтобы проверить лимит в 3 избранных в приоритете).
		{ID: "fav1", Name: "🇨🇭 Switzerland Fav 1", Protocol: "vless", Host: "192.0.2.1", Port: 8443, Network: "grpc", Security: "tls"},
		{ID: "fav2", Name: "🇦🇹 Austria Fav 2", Protocol: "vless", Host: "192.0.2.2", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "fav3", Name: "🇨🇿 Czech Fav 3", Protocol: "vless", Host: "192.0.2.3", Port: 2053, Network: "ws", Security: "tls"},
		{ID: "fav4", Name: "🇪🇪 Estonia Fav 4", Protocol: "vless", Host: "192.0.2.4", Port: 443, Network: "tcp", Security: "reality"},
		{ID: "favDead", Name: "🇬🇧 UK Fav Dead", Protocol: "vless", Host: "192.0.2.5", Port: 443, Network: "tcp", Security: "reality"},
	}

	pings := []PingResult{
		{ServerID: "ru1", Reachable: true, LatencyMs: 5},
		{ServerID: "ru2", Reachable: true, LatencyMs: 6},
		{ServerID: "de1", Reachable: true, LatencyMs: 20},
		{ServerID: "fi1", Reachable: true, LatencyMs: 22},
		{ServerID: "nl1", Reachable: true, LatencyMs: 24},
		{ServerID: "pl1", Reachable: true, LatencyMs: 26},
		{ServerID: "fr1", Reachable: true, LatencyMs: 28},
		{ServerID: "us1", Reachable: true, LatencyMs: 30},
		{ServerID: "no1", Reachable: true, LatencyMs: 65},
		{ServerID: "se1", Reachable: true, LatencyMs: 70},
		{ServerID: "lv1", Reachable: true, LatencyMs: 75},
		{ServerID: "fav1", Reachable: true, LatencyMs: 90},
		{ServerID: "fav2", Reachable: true, LatencyMs: 110},
		{ServerID: "fav3", Reachable: true, LatencyMs: 120},
		{ServerID: "fav4", Reachable: true, LatencyMs: 130},
		{ServerID: "favDead", Reachable: false, LatencyMs: 0},
	}

	favorites := []string{"ru1", "favDead", "fav2", "fav1", "fav3", "fav4"}
	got := SelectDiverseCandidates(servers, pings, favorites, 10)
	if len(got) != 10 {
		t.Fatalf("expected 10 candidates, got %d", len(got))
	}

	// Ни одного российского узла в кандидатах.
	for _, s := range got {
		if IsRussianNode(s) {
			t.Fatalf("russian node %q must be excluded from Smart Connect candidates", s.Name)
		}
	}

	// Первые 3 слота должны занять доступные избранные зарубежные узлы в порядке пинга.
	if got[0].ID != "fav1" || got[1].ID != "fav2" || got[2].ID != "fav3" {
		t.Fatalf("expected top 3 reachable favorites [fav1, fav2, fav3] first, got [%s, %s, %s]",
			got[0].ID, got[1].ID, got[2].ID)
	}

	// Должны присутствовать как :443, так и не-443/релейные узлы.
	count443 := 0
	countNon443 := 0
	for _, s := range got {
		if s.Port == 443 {
			count443++
		} else {
			countNon443++
		}
	}
	if count443 < 3 || countNon443 < 3 {
		t.Fatalf("expected mixed :443 (%d) and non-443/relay (%d) candidates", count443, countNon443)
	}

	// Проверяем дефолтные URL для HTTPS-пробы Google/YouTube.
	if len(defaultSmartProbeURLs) < 2 || defaultSmartProbeURLs[0] != "https://www.google.com/generate_204" {
		t.Fatalf("unexpected defaultSmartProbeURLs: %v", defaultSmartProbeURLs)
	}
}

func TestPickAndConnectBestFailover(t *testing.T) {
	mgr := NewManager()
	servers := []sub.ServerNode{
		{ID: "n1", Name: "Node-1", Protocol: "vless", Host: "198.51.100.1", Port: 443, Security: "reality"},
		{ID: "n2", Name: "Node-2", Protocol: "vless", Host: "198.51.101.2", Port: 443, Network: "grpc", Security: "tls"},
		{ID: "n3", Name: "Node-3", Protocol: "vless", Host: "203.0.113.3", Port: 443, Network: "ws", Security: "tls"},
		{ID: "n4", Name: "Node-4", Protocol: "trojan", Host: "192.0.2.4", Port: 443, Network: "tcp", Security: "tls"},
	}
	pings := []PingResult{
		{ServerID: "n1", Reachable: true, LatencyMs: 10},
		{ServerID: "n2", Reachable: true, LatencyMs: 20},
		{ServerID: "n3", Reachable: true, LatencyMs: 30},
		{ServerID: "n4", Reachable: true, LatencyMs: 40},
	}

	var tried []string
	res, err := mgr.PickAndConnectBest(context.Background(), servers, ConnectOptions{
		ExistingPings: pings,
		ConnectFunc: func(node sub.ServerNode, _ string, _ sub.BuildOptions) error {
			tried = append(tried, node.ID)
			return nil
		},
		StopFunc: func() error { return nil },
		ProbeFunc: func(_ context.Context, _ string, _ []string) (int64, error) {
			cur := tried[len(tried)-1]
			if cur == "n3" {
				return 42, nil
			}
			return 0, fmt.Errorf("tls blocked")
		},
	})
	if err != nil {
		t.Fatalf("expected failover success, got err: %v", err)
	}
	if res.Server.ID != "n3" || res.RTTMs != 42 || res.Attempts != 3 {
		t.Fatalf("unexpected smart connect result: %+v", res)
	}
	if len(tried) != 3 {
		t.Fatalf("expected search to stop immediately after n3, tried=%v", tried)
	}

	stopCalled := false
	_, failErr := mgr.PickAndConnectBest(context.Background(), servers, ConnectOptions{
		ExistingPings: pings,
		ConnectFunc:   func(_ sub.ServerNode, _ string, _ sub.BuildOptions) error { return nil },
		StopFunc:      func() error { stopCalled = true; return nil },
		ProbeFunc:     func(_ context.Context, _ string, _ []string) (int64, error) { return 0, fmt.Errorf("blocked") },
	})
	if failErr == nil || !stopCalled {
		t.Fatalf("expected error and StopFunc call when all nodes fail, err=%v stopCalled=%v", failErr, stopCalled)
	}
}

func TestDiagnosticsSummarySecretFree(t *testing.T) {
	secretSubURL := "https://sub.example.org/secret-token-xyz-999?key=SUPERSECRET"
	secretUpstream := "http://alice:TopSecretPass@10.1.2.3:3128"

	report := RunDiagnostics(secretSubURL, secretUpstream, []string{"Chromium", "Firefox"})
	jsonBytes, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	full := string(jsonBytes) + "\n" + report.Summary

	for _, secret := range []string{"secret-token-xyz-999", "SUPERSECRET", "TopSecretPass", "alice:"} {
		if strings.Contains(full, secret) {
			t.Fatalf("diagnostics leaked secret %q in output:\n%s", secret, full)
		}
	}
	for _, want := range []string{"sub.example.org", "http://10.1.2.3:3128", "Chromium", "MOS-VPN"} {
		if !strings.Contains(full, want) {
			t.Fatalf("expected %q in diagnostics output:\n%s", want, full)
		}
	}

	lines := strings.Split(strings.TrimSpace(report.Summary), "\n")
	if len(lines) < 6 || len(lines) > 8 {
		t.Fatalf("expected 6-8 line summary, got %d lines:\n%s", len(lines), report.Summary)
	}
}
