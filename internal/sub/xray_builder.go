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

// BuildOptions задаёт дополнительные параметры сборки конфигурации Xray.
type BuildOptions struct {
	DirectRU  bool
	DebugLogs bool
}

// BuildXrayConfig формирует JSON-конфигурацию Xray-core для выбранного узла.
func BuildXrayConfig(node ServerNode, subHost string) ([]byte, error) {
	return BuildXrayConfigWithOptions(node, subHost, BuildOptions{})
}

// BuildXrayConfigWithOptions формирует JSON-конфигурацию Xray-core с учётом настроек маршрутизации и логирования.
func BuildXrayConfigWithOptions(node ServerNode, subHost string, opts BuildOptions) ([]byte, error) {
	inbounds := buildLocalInbounds()

	if node.Protocol == "raw" {
		return buildRawConfig(node.RawConfig, inbounds, opts)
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
		{
			"tag":      "block",
			"protocol": "blackhole",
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

	if opts.DirectRU {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      []string{"domain:ru", "domain:xn--p1ai", "domain:su", "domain:mos.ru", "domain:gosuslugi.ru"},
			"outboundTag": "direct",
		})
	}

	// Блокируем QUIC (UDP:443), чтобы браузеры сразу переключались на TCP/HTTP2 поверх VLESS
	// и не зависали при воспроизведении YouTube Shorts.
	rules = append(rules, map[string]any{
		"type":        "field",
		"network":     "udp",
		"port":        "443",
		"outboundTag": "block",
	})

	rules = append(rules, map[string]any{
		"type":        "field",
		"network":     "tcp,udp",
		"outboundTag": "proxy",
	})

	logLevel := "info"
	if opts.DebugLogs {
		logLevel = "debug"
	}

	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": logLevel,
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
	sniffing := map[string]any{
		"enabled":      true,
		"destOverride": []string{"http", "tls"},
		"routeOnly":    true,
	}
	return []map[string]any{
		{
			"tag":      "http-in",
			"listen":   HTTPProxyAddr,
			"port":     HTTPProxyPort,
			"protocol": "http",
			"settings": map[string]any{
				"allowTransparent": false,
			},
			"sniffing": sniffing,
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
			"sniffing": sniffing,
		},
	}
}

func buildRawConfig(raw json.RawMessage, inbounds []map[string]any, opts BuildOptions) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("пустая JSON-конфигурация Xray")
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("ошибка разбора JSON-конфигурации Xray: %w", err)
	}
	cfg["inbounds"] = inbounds
	if opts.DebugLogs {
		cfg["log"] = map[string]any{"loglevel": "debug"}
	}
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
		netType := normalizeNetwork(node.Network)
		secType := strings.ToLower(strings.TrimSpace(node.Security))
		if node.Flow != "" && netType == "tcp" && (secType == "tls" || secType == "reality") {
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
			"serverName": sni,
		}
		if node.PinnedPeerCertSha256 != "" {
			tlsSettings["pinnedPeerCertSha256"] = node.PinnedPeerCertSha256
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
		if node.EarlyData > 0 && !strings.Contains(path, "ed=") {
			sep := "?"
			if strings.Contains(path, "?") {
				sep = "&"
			}
			path = fmt.Sprintf("%s%sed=%d", path, sep, node.EarlyData)
		}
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
		if node.Authority != "" {
			grpc["authority"] = node.Authority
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
		if node.XHTTPMode != "" {
			xh["mode"] = node.XHTTPMode
		}
		stream["xhttpSettings"] = xh
	case "tcp":
		if strings.EqualFold(node.HeaderType, "http") {
			header := map[string]any{
				"type": "http",
			}
			if node.HostHeader != "" || node.Path != "" {
				req := map[string]any{}
				if node.Path != "" {
					req["path"] = []string{node.Path}
				}
				if node.HostHeader != "" {
					req["headers"] = map[string]any{
						"Host": []string{node.HostHeader},
					}
				}
				header["request"] = req
			}
			stream["tcpSettings"] = map[string]any{
				"header": header,
			}
		}
	}

	return stream
}
