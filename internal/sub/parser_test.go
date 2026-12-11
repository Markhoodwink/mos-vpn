package sub

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	core "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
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
