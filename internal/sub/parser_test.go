package sub_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	_ "github.com/Markhoodwink/mos-vpn/internal/engine"
	. "github.com/Markhoodwink/mos-vpn/internal/sub"
	core "github.com/xtls/xray-core/core"
)

// Валидный 32-байтный публичный ключ X25519 в формате base64url без padding для тестов Reality.
const testRealityPBK = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

func assertValidXrayConfig(t *testing.T, node ServerNode, subHost string) {
	t.Helper()
	cfgBytes, err := BuildXrayConfig(node, subHost)
	if err != nil {
		t.Fatalf("BuildXrayConfig(%s) error: %v", node.Name, err)
	}
	if _, err := core.LoadConfig("json", bytes.NewReader(cfgBytes)); err != nil {
		t.Fatalf("xray core.LoadConfig(%s) error: %v\nJSON:\n%s", node.Name, err, string(cfgBytes))
	}
}

func TestParseAndBuildVLESSReality(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + testRealityPBK + "&sid=a1b2c3d4&spx=%2F&type=tcp#MSK-Reality"
	nodes, err := ParseInput(uri)
	if err != nil {
		t.Fatalf("ParseInput error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	n := nodes[0]
	if n.Protocol != "vless" || n.Security != "reality" || n.Flow != "xtls-rprx-vision" || n.PublicKey != testRealityPBK {
		t.Fatalf("unexpected parsed node: %+v", n)
	}
	assertValidXrayConfig(t, n, "sub.example.org")
}

func TestParseAndBuildVLESSWSTLS(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@ws.example.com:443?encryption=none&security=tls&sni=ws.example.com&fp=firefox&alpn=h2,http/1.1&type=ws&host=cdn.example.com&path=%2Fvless-ws#WS-TLS"
	nodes, err := ParseInput(uri)
	if err != nil {
		t.Fatalf("ParseInput error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	if nodes[0].Network != "ws" || nodes[0].Path != "/vless-ws" || len(nodes[0].ALPN) != 2 {
		t.Fatalf("unexpected WS node: %+v", nodes[0])
	}
	assertValidXrayConfig(t, nodes[0], "")
}

func TestParseAndBuildTrojan(t *testing.T) {
	uri := "trojan://secretpass@trojan.example.com:443?security=tls&sni=trojan.example.com&type=grpc&serviceName=mygrpc#Trojan-gRPC"
	nodes, err := ParseInput(uri)
	if err != nil {
		t.Fatalf("ParseInput error: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Protocol != "trojan" || nodes[0].ServiceName != "mygrpc" {
		t.Fatalf("unexpected trojan node: %+v", nodes)
	}
	assertValidXrayConfig(t, nodes[0], "")
}

func TestParseAndBuildVMess(t *testing.T) {
	rawJSON := `{"v":"2","ps":"VMess-Test","add":"vmess.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"vmess.example.com","path":"/ws","tls":"tls","sni":"vmess.example.com"}`
	uri := "vmess://" + base64.StdEncoding.EncodeToString([]byte(rawJSON))
	nodes, err := ParseInput(uri)
	if err != nil {
		t.Fatalf("ParseInput error: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Protocol != "vmess" || nodes[0].Port != 443 {
		t.Fatalf("unexpected vmess node: %+v", nodes)
	}
	assertValidXrayConfig(t, nodes[0], "")
}

func TestParseAndBuildShadowsocks(t *testing.T) {
	sip002User := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:my-secret-key"))
	sip002 := "ss://" + sip002User + "@ss1.example.com:8388#SS-SIP002"
	legacyPayload := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:legacy-pass@ss2.example.com:8389"))
	legacy := "ss://" + legacyPayload + "#SS-Legacy"

	nodes, err := ParseInput(sip002 + "\n" + legacy)
	if err != nil {
		t.Fatalf("ParseInput error: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 ss nodes, got %d", len(nodes))
	}
	for _, n := range nodes {
		assertValidXrayConfig(t, n, "")
	}
}

func TestParseBase64Subscription(t *testing.T) {
	list := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&type=tcp#NodeA",
		"trojan://pass123@b.example.com:443?security=tls&type=ws&path=/t#NodeB",
	}, "\n")
	encoded := base64.RawStdEncoding.EncodeToString([]byte(list))
	nodes, err := ParseInput(encoded)
	if err != nil {
		t.Fatalf("ParseInput base64 error: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
}

func TestParseHappEncryptedError(t *testing.T) {
	_, err := ParseInput("happ://crypt3/AbCdEf123456")
	if !errors.Is(err, ErrHappEncrypted) {
		t.Fatalf("expected ErrHappEncrypted, got %v", err)
	}

	b64Happ := base64.StdEncoding.EncodeToString([]byte("happ://crypt4/SecretPayload"))
	_, err = ParseInput(b64Happ)
	if !errors.Is(err, ErrHappEncrypted) {
		t.Fatalf("expected ErrHappEncrypted from base64, got %v", err)
	}
}

func TestParseDirectXrayJSON(t *testing.T) {
	raw := `{
		"remarks": "Direct-JSON",
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "freedom"
			}
		]
	}`
	nodes, err := ParseInput(raw)
	if err != nil {
		t.Fatalf("ParseInput raw JSON error: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Protocol != "raw" || nodes[0].Name != "Direct-JSON" {
		t.Fatalf("unexpected raw node: %+v", nodes)
	}
	assertValidXrayConfig(t, nodes[0], "")
}

func assertValidXrayConfigWithOptions(t *testing.T, node ServerNode, subHost string, opts BuildOptions) []byte {
	t.Helper()
	cfgBytes, err := BuildXrayConfigWithOptions(node, subHost, opts)
	if err != nil {
		t.Fatalf("BuildXrayConfigWithOptions(%s) error: %v", node.Name, err)
	}
	if _, err := core.LoadConfig("json", bytes.NewReader(cfgBytes)); err != nil {
		t.Fatalf("xray core.LoadConfig(%s) error: %v\nJSON:\n%s", node.Name, err, string(cfgBytes))
	}
	return cfgBytes
}

func TestParseAndBuildGRPCWithPCSAndStrippedFlow(t *testing.T) {
	pcs := "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	uri := "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?encryption=none&flow=xtls-rprx-vision&security=tls&sni=cdn.example.net&fp=edge&type=grpc&serviceName=x5.lk.v1.AccountService&mode=multi&authority=grpc.example.net&pcs=" + strings.ReplaceAll(pcs, ":", "%3A") + "#GRPC-PCS"
	nodes, err := ParseInput(uri)
	if err != nil {
		t.Fatalf("ParseInput error: %v", err)
	}
	n := nodes[0]
	if n.Flow != "" {
		t.Fatalf("expected flow to be stripped on grpc, got %q", n.Flow)
	}
	if n.PinnedPeerCertSha256 != pcs {
		t.Fatalf("expected pcs %q, got %q", pcs, n.PinnedPeerCertSha256)
	}
	if n.SNI != "cdn.example.net" || n.Authority != "grpc.example.net" || n.GRPCMode != "multi" {
		t.Fatalf("unexpected grpc fields: %+v", n)
	}
	cfgBytes := assertValidXrayConfigWithOptions(t, n, "", BuildOptions{DirectRU: true})
	if !strings.Contains(string(cfgBytes), `"pinnedPeerCertSha256"`) || !strings.Contains(string(cfgBytes), `"multiMode": true`) {
		t.Fatalf("expected pinnedPeerCertSha256 and multiMode in config:\n%s", string(cfgBytes))
	}
}

func TestParseAliasesAndXHTTPAndWS(t *testing.T) {
	wsURI := "vless://11111111-2222-3333-4444-555555555555@198.51.100.20:443?security=tls&insecure=1&serverName=sni.example.org&type=ws&path=%2Fws&host=cdn.example.org&ed=2048&flow=xtls-rprx-vision#WS-ED"
	xhttpURI := "vless://11111111-2222-3333-4444-555555555555@198.51.100.21:443?security=reality&pbk=" + testRealityPBK + "&sid=0102&sni=example.com&type=xhttp&path=%2Fxh&mode=packet-up#XHTTP"
	tcpHTTPURI := "vless://11111111-2222-3333-4444-555555555555@198.51.100.22:80?security=none&type=tcp&headerType=http&host=fake.example.com&path=%2Flogin#TCP-HTTP"

	nodes, err := ParseInput(wsURI + "\n" + xhttpURI + "\n" + tcpHTTPURI)
	if err != nil {
		t.Fatalf("ParseInput error: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}

	if !nodes[0].AllowInsecure || nodes[0].SNI != "sni.example.org" || nodes[0].Flow != "" || nodes[0].EarlyData != 2048 {
		t.Fatalf("unexpected WS node: %+v", nodes[0])
	}
	wsCfg := assertValidXrayConfigWithOptions(t, nodes[0], "", BuildOptions{DirectRU: true})
	if !strings.Contains(string(wsCfg), "/ws?ed=2048") {
		t.Fatalf("expected /ws?ed=2048 in ws config")
	}

	if nodes[1].Fingerprint != "chrome" || nodes[1].XHTTPMode != "packet-up" {
		t.Fatalf("unexpected XHTTP node: %+v", nodes[1])
	}
	assertValidXrayConfigWithOptions(t, nodes[1], "", BuildOptions{DirectRU: true})

	assertValidXrayConfigWithOptions(t, nodes[2], "", BuildOptions{DirectRU: false})
}

func TestDirectRURoutingRulePresent(t *testing.T) {
	node := ServerNode{
		ID:       "ru-test",
		Name:     "RU-Test",
		Protocol: "vless",
		Host:     "198.51.100.30",
		Port:     443,
		UUID:     "11111111-2222-3333-4444-555555555555",
		Network:  "tcp",
		Security: "tls",
		SNI:      "example.com",
	}
	cfgBytes := assertValidXrayConfigWithOptions(t, node, "", BuildOptions{DirectRU: true, DebugLogs: true})

	var cfg map[string]any
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	rawStr := string(cfgBytes)
	for _, want := range []string{"domain:ru", "domain:xn--p1ai", "domain:mos.ru", "domain:gosuslugi.ru", `"loglevel": "debug"`} {
		if !strings.Contains(rawStr, want) {
			t.Fatalf("expected %s in generated config", want)
		}
	}
}

func TestQUICBlockRuleAndDomainStrategyAsIs(t *testing.T) {
	node := ServerNode{
		ID:       "quic-test",
		Name:     "QUIC-Test",
		Protocol: "vless",
		Host:     "198.51.100.31",
		Port:     443,
		UUID:     "11111111-2222-3333-4444-555555555555",
		Network:  "tcp",
		Security: "tls",
		SNI:      "example.com",
	}
	cfgBytes := assertValidXrayConfigWithOptions(t, node, "", BuildOptions{})

	var cfg struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
		Routing struct {
			DomainStrategy string `json:"domainStrategy"`
			Rules          []struct {
				Type        string `json:"type"`
				Network     string `json:"network"`
				Port        string `json:"port"`
				OutboundTag string `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}

	if cfg.Routing.DomainStrategy != "AsIs" {
		t.Fatalf("expected routing.domainStrategy=AsIs, got %q", cfg.Routing.DomainStrategy)
	}

	hasBlockOutbound := false
	for _, ob := range cfg.Outbounds {
		if ob.Tag == "block" && ob.Protocol == "blackhole" {
			hasBlockOutbound = true
			break
		}
	}
	if !hasBlockOutbound {
		t.Fatalf("expected blackhole outbound with tag=block in outbounds: %+v", cfg.Outbounds)
	}

	blockIdx := -1
	proxyIdx := -1
	for i, rule := range cfg.Routing.Rules {
		if rule.OutboundTag == "block" && rule.Network == "udp" && rule.Port == "443" {
			blockIdx = i
		}
		if rule.OutboundTag == "proxy" && rule.Network == "tcp,udp" {
			proxyIdx = i
		}
	}
	if blockIdx == -1 {
		t.Fatalf("expected UDP:443 block rule in routing.rules: %+v", cfg.Routing.Rules)
	}
	if proxyIdx == -1 || blockIdx > proxyIdx {
		t.Fatalf("expected QUIC block rule (idx=%d) before proxy fallback rule (idx=%d)", blockIdx, proxyIdx)
	}
}

func TestUpstreamProxyChainingXrayConfig(t *testing.T) {
	realityNode := ServerNode{
		ID:          "up-reality",
		Name:        "School-Chain-Reality",
		Protocol:    "vless",
		Host:        "198.51.100.40",
		Port:        443,
		UUID:        "11111111-2222-3333-4444-555555555555",
		Network:     "tcp",
		Security:    "reality",
		SNI:         "www.microsoft.com",
		Fingerprint: "chrome",
		PublicKey:   testRealityPBK,
		ShortID:     "0102",
	}

	cfgNoAuth := assertValidXrayConfigWithOptions(t, realityNode, "", BuildOptions{
		UpstreamProxy: "http://10.0.0.1:3128",
	})
	for _, want := range []string{`"tag": "upstream-proxy"`, `"protocol": "http"`, `"dialerProxy": "upstream-proxy"`, `"address": "10.0.0.1"`} {
		if !strings.Contains(string(cfgNoAuth), want) {
			t.Fatalf("expected %s in chained config:\n%s", want, string(cfgNoAuth))
		}
	}

	cfgAuth := assertValidXrayConfigWithOptions(t, realityNode, "", BuildOptions{
		UpstreamProxy: "http://student:secret@10.0.0.1:8080",
	})
	for _, want := range []string{`"user": "student"`, `"pass": "secret"`, `"dialerProxy": "upstream-proxy"`} {
		if !strings.Contains(string(cfgAuth), want) {
			t.Fatalf("expected %s in authenticated chained config:\n%s", want, string(cfgAuth))
		}
	}

	ssNode := ServerNode{
		ID:       "up-ss",
		Name:     "School-Chain-SS",
		Protocol: "ss",
		Host:     "198.51.100.41",
		Port:     8388,
		Method:   "aes-256-gcm",
		Password: "ss-password",
	}
	assertValidXrayConfigWithOptions(t, ssNode, "", BuildOptions{
		UpstreamProxy: "10.0.0.1:3128",
	})

	if _, err := BuildXrayConfigWithOptions(realityNode, "", BuildOptions{UpstreamProxy: "http://127.0.0.1:10809"}); err == nil {
		t.Fatalf("expected error for loopback self-proxy")
	}
	if _, err := BuildXrayConfigWithOptions(realityNode, "", BuildOptions{UpstreamProxy: "socks5://10.0.0.1:1080"}); err == nil {
		t.Fatalf("expected error for non-http upstream proxy")
	}
}
