package sub

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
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
	DirectRU      bool
	DebugLogs     bool
	UpstreamProxy string
}

// NormalizeUpstreamProxy проверяет и нормализует адрес внешнего школьного HTTP-прокси.
func NormalizeUpstreamProxy(raw string) (normalized string, host string, port int, user string, pass string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", 0, "", "", nil
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}

	u, parseErr := url.Parse(candidate)
	if parseErr != nil || u.Scheme == "" || u.Host == "" {
		return "", "", 0, "", "", fmt.Errorf("некорректный адрес прокси: укажите http://ip:port или http://логин:пароль@ip:port")
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return "", "", 0, "", "", fmt.Errorf("поддерживается только HTTP-прокси формата http://ip:port или http://логин:пароль@ip:port")
	}

	host = strings.TrimSpace(u.Hostname())
	portStr := strings.TrimSpace(u.Port())
	if host == "" || portStr == "" {
		return "", "", 0, "", "", fmt.Errorf("укажите адрес и порт школьного HTTP-прокси (например, http://10.0.0.1:3128)")
	}
	port, convErr := strconv.Atoi(portStr)
	if convErr != nil || port < 1 || port > 65535 {
		return "", "", 0, "", "", fmt.Errorf("некорректный порт внешнего прокси: %s", portStr)
	}

	lowerHost := strings.ToLower(host)
	if (lowerHost == "127.0.0.1" || lowerHost == "localhost" || lowerHost == "::1") && (port == HTTPProxyPort || port == SOCKSProxyPort) {
		return "", "", 0, "", "", fmt.Errorf("нельзя указать локальный прокси MOS-VPN (127.0.0.1:10808/10809) в качестве внешнего прокси")
	}

	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	u.Scheme = "http"
	u.Path = ""
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	normalized = u.String()
	return normalized, host, port, user, pass, nil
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

	var upstreamOutbound map[string]any
	if strings.TrimSpace(opts.UpstreamProxy) != "" {
		_, upHost, upPort, upUser, upPass, upErr := NormalizeUpstreamProxy(opts.UpstreamProxy)
		if upErr != nil {
			return nil, upErr
		}
		serverEntry := map[string]any{
			"address": upHost,
			"port":    upPort,
		}
		if upUser != "" || upPass != "" {
			serverEntry["users"] = []map[string]any{
				{
					"user": upUser,
					"pass": upPass,
				},
			}
		}
		upstreamStream := map[string]any{
			"network": "tcp",
		}
		applyLowLatencySockopt(upstreamStream)
		upstreamOutbound = map[string]any{
			"tag":      "upstream-proxy",
			"protocol": "http",
			"settings": map[string]any{
				"servers": []map[string]any{serverEntry},
			},
			"streamSettings": upstreamStream,
		}
		stream, _ := proxyOutbound["streamSettings"].(map[string]any)
		if stream == nil {
			stream = map[string]any{"network": "tcp"}
		}
		sockopt, _ := stream["sockopt"].(map[string]any)
		if sockopt == nil {
			sockopt = map[string]any{}
		}
		sockopt["dialerProxy"] = "upstream-proxy"
		stream["sockopt"] = sockopt
		applyLowLatencySockopt(stream)
		proxyOutbound["streamSettings"] = stream
	} else {
		stream, _ := proxyOutbound["streamSettings"].(map[string]any)
		if stream == nil {
			stream = map[string]any{"network": "tcp"}
		}
		applyLowLatencySockopt(stream)
		proxyOutbound["streamSettings"] = stream
	}

	proxyOutbound["mux"] = map[string]any{
		"enabled":     false,
		"concurrency": -1,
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
	if upstreamOutbound != nil {
		outbounds = append(outbounds, upstreamOutbound)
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
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"handshake":    8,
					"connIdle":     600,
					"uplinkOnly":   2,
					"downlinkOnly": 5,
				},
			},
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

// applyLowLatencySockopt добавляет параметры низкой задержки и keepalive в streamSettings.sockopt,
// сохраняя существующие ключи (например, dialerProxy).
func applyLowLatencySockopt(streamSettings map[string]any) {
	if streamSettings == nil {
		return
	}
	sockopt, _ := streamSettings["sockopt"].(map[string]any)
	if sockopt == nil {
		sockopt = map[string]any{}
	}
	sockopt["tcpNoDelay"] = true
	sockopt["tcpKeepAliveIdle"] = 15
	sockopt["tcpKeepAliveInterval"] = 10
	sockopt["tcpUserTimeout"] = 10000
	streamSettings["sockopt"] = sockopt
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
			"serviceName":           node.ServiceName,
			"idle_timeout":          30,
			"health_check_timeout":  10,
			"permit_without_stream": true,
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
