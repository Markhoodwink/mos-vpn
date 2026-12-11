package sub

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

const (
	// HTTPProxyAddr — адрес привязки локального HTTP-прокси.
	HTTPProxyAddr = "127.0.0.1"
	// HTTPProxyPort — порт локального HTTP-прокси.
	HTTPProxyPort = 10809
	// SOCKSProxyAddr — адрес привязки локального SOCKS5-прокси.
	SOCKSProxyAddr = "127.0.0.1"
	// SOCKSProxyPort — порт локального SOCKS5-прокси.
	SOCKSProxyPort = 10808
)

// BuildXrayConfig формирует JSON-конфигурацию Xray-core для выбранного узла.
func BuildXrayConfig(node ServerNode, subHost string) ([]byte, error) {
	inbounds := buildLocalInbounds()

	if node.Protocol == "raw" {
		return buildRawConfig(node.RawConfig, inbounds)
	}

	proxyOutbound, err := buildProxyOutbound(node)
	if err != nil {
		return nil, err
	}

	outbounds := []map[string]any{
		proxyOutbound,
		{
			"tag":      "direct",
			"protocol": "freedom",
		},
	}

	rules := []map[string]any{
		{
			"type":        "field",
			"ip":          []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
			"outboundTag": "direct",
		},
	}

	cleanSubHost := strings.TrimSpace(subHost)
	if cleanSubHost != "" {
		if ip := net.ParseIP(cleanSubHost); ip != nil {
			rules = append(rules, map[string]any{
				"type":        "field",
				"ip":          []string{cleanSubHost},
				"outboundTag": "direct",
			})
		} else {
			rules = append(rules, map[string]any{
				"type":        "field",
				"domain":      []string{"full:" + cleanSubHost},
				"outboundTag": "direct",
			})
		}
	}

	rules = append(rules, map[string]any{
		"type":        "field",
		"network":     "tcp,udp",
		"outboundTag": "proxy",
	})

	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}

	return json.MarshalIndent(cfg, "", "  ")
}

func buildLocalInbounds() []map[string]any {
	return []map[string]any{
		{
			"tag":      "http-in",
			"listen":   HTTPProxyAddr,
			"port":     HTTPProxyPort,
			"protocol": "http",
			"settings": map[string]any{
				"allowTransparent": false,
			},
		},
		{
			"tag":      "socks-in",
			"listen":   SOCKSProxyAddr,
			"port":     SOCKSProxyPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls"},
			},
		},
	}
}

func buildRawConfig(raw json.RawMessage, inbounds []map[string]any) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("пустая JSON-конфигурация Xray")
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("ошибка разбора JSON-конфигурации Xray: %w", err)
	}
	cfg["inbounds"] = inbounds
	return json.MarshalIndent(cfg, "", "  ")
}

func buildProxyOutbound(node ServerNode) (map[string]any, error) {
	var settings map[string]any

	switch node.Protocol {
	case "vless":
		enc := node.Encryption
		if enc == "" {
			enc = "none"
		}
		user := map[string]any{
			"id":         node.UUID,
			"encryption": enc,
		}
		if node.Flow != "" {
			user["flow"] = node.Flow
		}
		settings = map[string]any{
			"vnext": []map[string]any{
				{
					"address": node.Host,
					"port":    node.Port,
					"users":   []map[string]any{user},
				},
			},
		}
	case "vmess":
		sec := node.Method
		if sec == "" {
			sec = "auto"
		}
		settings = map[string]any{
			"vnext": []map[string]any{
				{
					"address": node.Host,
					"port":    node.Port,
					"users": []map[string]any{
						{
							"id":       node.UUID,
							"alterId":  node.AlterID,
							"security": sec,
						},
					},
				},
			},
		}
	case "trojan":
		settings = map[string]any{
			"servers": []map[string]any{
				{
					"address":  node.Host,
					"port":     node.Port,
					"password": node.Password,
				},
			},
		}
	case "ss":
		settings = map[string]any{
			"servers": []map[string]any{
				{
					"address":  node.Host,
					"port":     node.Port,
					"method":   node.Method,
					"password": node.Password,
				},
			},
		}
	default:
		return nil, fmt.Errorf("неподдерживаемый протокол: %s", node.Protocol)
	}

	outbound := map[string]any{
		"tag":      "proxy",
		"protocol": mapOutboundProtocol(node.Protocol),
		"settings": settings,
	}

	if node.Protocol != "ss" {
		outbound["streamSettings"] = buildStreamSettings(node)
	} else {
		outbound["streamSettings"] = map[string]any{
			"network": "tcp",
		}
	}

	return outbound, nil
}

func mapOutboundProtocol(proto string) string {
	if proto == "ss" {
		return "shadowsocks"
	}
	return proto
}

func buildStreamSettings(node ServerNode) map[string]any {
	network := normalizeNetwork(node.Network)
	if network == "" {
		network = "tcp"
	}
	security := strings.ToLower(strings.TrimSpace(node.Security))
	if security == "" {
		security = "none"
	}

	stream := map[string]any{
		"network":  network,
		"security": security,
	}

	switch security {
	case "tls":
		sni := firstNonEmpty(node.SNI, node.HostHeader, node.Host)
		tlsSettings := map[string]any{
			"serverName":    sni,
			"allowInsecure": node.AllowInsecure,
		}
		if node.Fingerprint != "" {
			tlsSettings["fingerprint"] = node.Fingerprint
		}
		if len(node.ALPN) > 0 {
			tlsSettings["alpn"] = node.ALPN
		}
		stream["tlsSettings"] = tlsSettings
	case "reality":
		sni := firstNonEmpty(node.SNI, node.Host)
		fp := firstNonEmpty(node.Fingerprint, "chrome")
		realitySettings := map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   node.PublicKey,
			"shortId":     node.ShortID,
		}
		if node.SpiderX != "" {
			realitySettings["spiderX"] = node.SpiderX
		}
		stream["realitySettings"] = realitySettings
	}

	switch network {
	case "ws":
		path := firstNonEmpty(node.Path, "/")
		ws := map[string]any{
			"path": path,
		}
		if node.HostHeader != "" {
			ws["host"] = node.HostHeader
		}
		stream["wsSettings"] = ws
	case "grpc":
		grpc := map[string]any{
			"serviceName": node.ServiceName,
		}
		if strings.EqualFold(node.GRPCMode, "multi") {
			grpc["multiMode"] = true
		}
		stream["grpcSettings"] = grpc
	case "httpupgrade":
		hu := map[string]any{
			"path": firstNonEmpty(node.Path, "/"),
		}
		if node.HostHeader != "" {
			hu["host"] = node.HostHeader
		}
		stream["httpupgradeSettings"] = hu
	case "xhttp":
		xh := map[string]any{
			"path": firstNonEmpty(node.Path, "/"),
		}
		if node.HostHeader != "" {
			xh["host"] = node.HostHeader
		}
		stream["xhttpSettings"] = xh
	case "tcp":
		if strings.EqualFold(node.HeaderType, "http") {
			tcp := map[string]any{
				"header": map[string]any{
					"type": "http",
				},
			}
			stream["tcpSettings"] = tcp
		}
	}

	return stream
}
