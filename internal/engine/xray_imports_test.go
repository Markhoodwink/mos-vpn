package engine

import (
	"bytes"
	"testing"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
	core "github.com/xtls/xray-core/core"
)

const testSelectiveRealityPBK = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

func TestSelectiveXrayImportsInstantiateAllProtocols(t *testing.T) {
	cases := []struct {
		name    string
		uri     string
		subHost string
		opts    sub.BuildOptions
	}{
		{
			name:    "VLESS+Reality+Vision+DirectRU+QUIC",
			uri:     "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + testSelectiveRealityPBK + "&sid=a1b2c3d4&spx=%2F&type=tcp#Reality",
			subHost: "sub.example.org",
			opts:    sub.BuildOptions{DirectRU: true},
		},
		{
			name: "VLESS+gRPC+TLS+PCS",
			uri:  "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:443?security=tls&sni=cdn.example.net&fp=edge&type=grpc&serviceName=x5.lk.v1.AccountService&mode=multi&authority=grpc.example.net&pcs=AA%3ABB%3ACC%3ADD%3AEE%3AFF%3A00%3A11%3A22%3A33%3A44%3A55%3A66%3A77%3A88%3A99%3AAA%3ABB%3ACC%3ADD%3AEE%3AFF%3A00%3A11%3A22%3A33%3A44%3A55%3A66%3A77%3A88%3A99#gRPC",
			opts: sub.BuildOptions{DirectRU: true},
		},
		{
			name: "VLESS+WS+TLS",
			uri:  "vless://11111111-2222-3333-4444-555555555555@198.51.100.3:443?security=tls&sni=ws.example.com&fp=firefox&alpn=h2,http/1.1&type=ws&host=cdn.example.com&path=%2Fvless-ws&ed=2048#WS",
		},
		{
			name: "VLESS+xHTTP+Reality",
			uri:  "vless://11111111-2222-3333-4444-555555555555@198.51.100.4:443?security=reality&pbk=" + testSelectiveRealityPBK + "&sid=0102&sni=example.com&type=xhttp&path=%2Fxh&mode=packet-up#xHTTP",
		},
		{
			name: "VLESS+HTTPUpgrade+TLS",
			uri:  "vless://11111111-2222-3333-4444-555555555555@198.51.100.5:443?security=tls&sni=hu.example.com&type=httpupgrade&path=%2Fhu&host=hu.example.com#HTTPUpgrade",
		},
		{
			name: "Trojan+gRPC+TLS",
			uri:  "trojan://secretpass@198.51.100.6:443?security=tls&sni=trojan.example.com&type=grpc&serviceName=mygrpc#Trojan",
		},
		{
			name: "VMess+WS+TLS",
			uri:  "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3MtVGVzdCIsImFkZCI6InZtZXNzLmV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsInR5cGUiOiJub25lIiwiaG9zdCI6InZtZXNzLmV4YW1wbGUuY29tIiwicGF0aCI6Ii93cyIsInRscyI6InRscyIsInNuaSI6InZtZXNzLmV4YW1wbGUuY29tIn0=",
		},
		{
			name: "Shadowsocks+SIP002",
			uri:  "ss://YWVzLTI1Ni1nY206bXktc2VjcmV0LWtleQ@198.51.100.7:8388#SS",
		},
		{
			name: "VLESS+TCP+HTTPHeader",
			uri:  "vless://11111111-2222-3333-4444-555555555555@198.51.100.8:80?security=none&type=tcp&headerType=http&host=fake.example.com&path=%2Flogin#TCP-HTTP",
		},
		{
			name: "VLESS+Reality+UpstreamProxy",
			uri:  "vless://11111111-2222-3333-4444-555555555555@198.51.100.9:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + testSelectiveRealityPBK + "&sid=0102&type=tcp#Upstream",
			opts: sub.BuildOptions{
				DirectRU:      true,
				UpstreamProxy: "http://student:secret@10.0.0.1:3128",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodes, err := sub.ParseInput(tc.uri)
			if err != nil {
				t.Fatalf("ParseInput(%s) error: %v", tc.name, err)
			}
			if len(nodes) != 1 {
				t.Fatalf("expected 1 node for %s, got %d", tc.name, len(nodes))
			}

			cfgBytes, err := sub.BuildXrayConfigWithOptions(nodes[0], tc.subHost, tc.opts)
			if err != nil {
				t.Fatalf("BuildXrayConfigWithOptions(%s) error: %v", tc.name, err)
			}

			cfg, err := core.LoadConfig("json", bytes.NewReader(cfgBytes))
			if err != nil {
				t.Fatalf("core.LoadConfig(%s) error: %v\nJSON:\n%s", tc.name, err, string(cfgBytes))
			}

			inst, err := core.New(cfg)
			if err != nil {
				t.Fatalf("core.New(%s) error: %v\nJSON:\n%s", tc.name, err, string(cfgBytes))
			}
			_ = inst.Close()
		})
	}
}
