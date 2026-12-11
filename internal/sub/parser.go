package sub

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParseInput разбирает подписку (Base64, список URI, одиночный ключ или JSON-конфиг Xray).
func ParseInput(input string) ([]ServerNode, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(input, "\ufeff"))
	if trimmed == "" {
		return nil, fmt.Errorf("пустой ввод: вставьте ссылку подписки, ключ или JSON-конфиг")
	}
	if hasHappCryptPrefix(trimmed) {
		return nil, ErrHappEncrypted
	}

	// 1. Попытка разобрать как прямой JSON-конфиг Xray (объект или массив).
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		nodes, err := parseRawXrayJSON(trimmed)
		if err == nil && len(nodes) > 0 {
			return nodes, nil
		}
		if err != nil {
			return nil, err
		}
	}

	// 2. Если строка не содержит явных схем URI, пробуем декодировать Base64.
	text := trimmed
	if !containsKnownScheme(trimmed) {
		if decoded, ok := tryDecodeBase64(trimmed); ok {
			decoded = strings.TrimSpace(decoded)
			if hasHappCryptPrefix(decoded) {
				return nil, ErrHappEncrypted
			}
			if strings.HasPrefix(decoded, "{") || strings.HasPrefix(decoded, "[") {
				if nodes, err := parseRawXrayJSON(decoded); err == nil && len(nodes) > 0 {
					return nodes, nil
				}
			}
			text = decoded
		}
	}

	lines := splitLines(text)
	nodes := make([]ServerNode, 0, len(lines))
	for _, line := range lines {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if hasHappCryptPrefix(line) {
			return nil, ErrHappEncrypted
		}
		node, ok, err := parseSingleURI(line, len(nodes))
		if !ok {
			continue
		}
		if err != nil {
			continue
		}
		nodes = append(nodes, node)
	}

	if len(nodes) == 0 {
		return nil, fmt.Errorf("не найдено ни одного поддерживаемого сервера (vless, trojan, vmess, ss или JSON Xray)")
	}
	return nodes, nil
}

func hasHappCryptPrefix(s string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "happ://crypt")
}

func containsKnownScheme(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "vless://") ||
		strings.Contains(lower, "trojan://") ||
		strings.Contains(lower, "vmess://") ||
		strings.Contains(lower, "ss://")
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	raw := strings.Split(s, "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		out = append(out, strings.TrimSpace(line))
	}
	return out
}

func tryDecodeBase64(s string) (string, bool) {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if cleaned == "" {
		return "", false
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(cleaned); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func makeNodeID(raw string, idx int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%s", idx, raw)))
	return hex.EncodeToString(sum[:6])
}

func parseRawXrayJSON(trimmed string) ([]ServerNode, error) {
	if strings.HasPrefix(trimmed, "[") {
		var arr []json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
			return nil, fmt.Errorf("некорректный JSON-массив Xray: %w", err)
		}
		var nodes []ServerNode
		for i, item := range arr {
			node, err := validateRawObject(item, i)
			if err != nil {
				continue
			}
			nodes = append(nodes, node)
		}
		if len(nodes) == 0 {
			return nil, fmt.Errorf("в JSON-массиве не найдено корректных конфигураций Xray")
		}
		return nodes, nil
	}

	node, err := validateRawObject(json.RawMessage(trimmed), 0)
	if err != nil {
		return nil, err
	}
	return []ServerNode{node}, nil
}

func validateRawObject(raw json.RawMessage, idx int) (ServerNode, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ServerNode{}, fmt.Errorf("некорректный JSON-объект Xray: %w", err)
	}
	if _, ok := obj["outbounds"]; !ok {
		return ServerNode{}, fmt.Errorf("JSON-конфиг Xray должен содержать поле outbounds")
	}

	name := fmt.Sprintf("Конфиг Xray #%d", idx+1)
	if remarks, ok := obj["remarks"].(string); ok && strings.TrimSpace(remarks) != "" {
		name = strings.TrimSpace(remarks)
	}
	host := "xray-json"
	port := 443
	if outs, ok := obj["outbounds"].([]any); ok && len(outs) > 0 {
		if first, ok := outs[0].(map[string]any); ok {
			if addr, p := extractRawHostPort(first); addr != "" {
				host = addr
				if p > 0 {
					port = p
				}
			}
		}
	}

	return ServerNode{
		ID:        makeNodeID(string(raw), idx),
		Name:      name,
		Protocol:  "raw",
		Host:      host,
		Port:      port,
		RawConfig: raw,
		Network:   "raw",
		Security:  "custom",
	}, nil
}

func extractRawHostPort(outbound map[string]any) (string, int) {
	settings, ok := outbound["settings"].(map[string]any)
	if !ok {
		return "", 0
	}
	if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
		if item, ok := vnext[0].(map[string]any); ok {
			addr, _ := item["address"].(string)
			p, _ := item["port"].(float64)
			return addr, int(p)
		}
	}
	if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
		if item, ok := servers[0].(map[string]any); ok {
			addr, _ := item["address"].(string)
			p, _ := item["port"].(float64)
			return addr, int(p)
		}
	}
	return "", 0
}

func parseSingleURI(line string, idx int) (ServerNode, bool, error) {
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		n, err := parseVLESS(line, idx)
		return n, true, err
	case strings.HasPrefix(lower, "trojan://"):
		n, err := parseTrojan(line, idx)
		return n, true, err
	case strings.HasPrefix(lower, "vmess://"):
		n, err := parseVMess(line, idx)
		return n, true, err
	case strings.HasPrefix(lower, "ss://"):
		n, err := parseSS(line, idx)
		return n, true, err
	default:
		return ServerNode{}, false, nil
	}
}

func parseVLESS(raw string, idx int) (ServerNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ServerNode{}, err
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || host == "" || port <= 0 {
		return ServerNode{}, fmt.Errorf("некорректный адрес VLESS")
	}

	q := u.Query()
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return ServerNode{}, fmt.Errorf("отсутствует UUID в ссылке VLESS")
	}

	network := normalizeNetwork(q.Get("type"))
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}
	encryption := strings.TrimSpace(q.Get("encryption"))
	if encryption == "" {
		encryption = "none"
	}

	name := decodeFragment(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("VLESS %s:%d", host, port)
	}

	return ServerNode{
		ID:            makeNodeID(raw, idx),
		Name:          name,
		Protocol:      "vless",
		Host:          host,
		Port:          port,
		RawURI:        raw,
		UUID:          uuid,
		Encryption:    encryption,
		Flow:          strings.TrimSpace(q.Get("flow")),
		Network:       network,
		Security:      security,
		SNI:           firstNonEmpty(q.Get("sni"), q.Get("peer")),
		Fingerprint:   strings.TrimSpace(q.Get("fp")),
		ALPN:          splitCSV(q.Get("alpn")),
		AllowInsecure: parseBoolFlag(q.Get("allowInsecure"), q.Get("insecure")),
		PublicKey:     strings.TrimSpace(q.Get("pbk")),
		ShortID:       strings.TrimSpace(q.Get("sid")),
		SpiderX:       strings.TrimSpace(q.Get("spx")),
		Path:          strings.TrimSpace(q.Get("path")),
		HostHeader:    strings.TrimSpace(q.Get("host")),
		ServiceName:   strings.TrimSpace(q.Get("serviceName")),
		GRPCMode:      strings.TrimSpace(q.Get("mode")),
		HeaderType:    strings.TrimSpace(q.Get("headerType")),
	}, nil
}

func parseTrojan(raw string, idx int) (ServerNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ServerNode{}, err
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || host == "" || port <= 0 {
		return ServerNode{}, fmt.Errorf("некорректный адрес Trojan")
	}

	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	if password == "" {
		return ServerNode{}, fmt.Errorf("отсутствует пароль в ссылке Trojan")
	}

	q := u.Query()
	network := normalizeNetwork(q.Get("type"))
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "tls"
	}

	name := decodeFragment(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Trojan %s:%d", host, port)
	}

	return ServerNode{
		ID:            makeNodeID(raw, idx),
		Name:          name,
		Protocol:      "trojan",
		Host:          host,
		Port:          port,
		RawURI:        raw,
		Password:      password,
		Network:       network,
		Security:      security,
		SNI:           firstNonEmpty(q.Get("sni"), q.Get("peer")),
		Fingerprint:   strings.TrimSpace(q.Get("fp")),
		ALPN:          splitCSV(q.Get("alpn")),
		AllowInsecure: parseBoolFlag(q.Get("allowInsecure"), q.Get("insecure")),
		PublicKey:     strings.TrimSpace(q.Get("pbk")),
		ShortID:       strings.TrimSpace(q.Get("sid")),
		SpiderX:       strings.TrimSpace(q.Get("spx")),
		Path:          strings.TrimSpace(q.Get("path")),
		HostHeader:    strings.TrimSpace(q.Get("host")),
		ServiceName:   strings.TrimSpace(q.Get("serviceName")),
		GRPCMode:      strings.TrimSpace(q.Get("mode")),
		HeaderType:    strings.TrimSpace(q.Get("headerType")),
	}, nil
}

type vmessPayload struct {
	V    any    `json:"v"`
	PS   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Aid  any    `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni"`
	ALPN string `json:"alpn"`
	FP   string `json:"fp"`
}

func parseVMess(raw string, idx int) (ServerNode, error) {
	payload := strings.TrimPrefix(raw, "vmess://")
	payload = strings.TrimPrefix(payload, "VMESS://")
	decoded, ok := tryDecodeBase64(payload)
	if !ok {
		return ServerNode{}, fmt.Errorf("не удалось декодировать Base64 в ссылке VMess")
	}

	var v vmessPayload
	if err := json.Unmarshal([]byte(decoded), &v); err != nil {
		return ServerNode{}, fmt.Errorf("некорректный JSON в ссылке VMess: %w", err)
	}

	port := parseAnyInt(v.Port)
	if v.Add == "" || port <= 0 || v.ID == "" {
		return ServerNode{}, fmt.Errorf("неполные данные VMess")
	}

	security := strings.ToLower(strings.TrimSpace(v.TLS))
	if security == "" || security == "0" || security == "false" {
		security = "none"
	} else if security == "1" || security == "true" {
		security = "tls"
	}

	method := strings.TrimSpace(v.Scy)
	if method == "" {
		method = "auto"
	}

	name := strings.TrimSpace(v.PS)
	if name == "" {
		name = fmt.Sprintf("VMess %s:%d", v.Add, port)
	}

	network := normalizeNetwork(v.Net)
	serviceName := ""
	if network == "grpc" {
		serviceName = strings.TrimSpace(v.Path)
	}

	return ServerNode{
		ID:          makeNodeID(raw, idx),
		Name:        name,
		Protocol:    "vmess",
		Host:        strings.TrimSpace(v.Add),
		Port:        port,
		RawURI:      raw,
		UUID:        strings.TrimSpace(v.ID),
		AlterID:     parseAnyInt(v.Aid),
		Method:      method,
		Network:     network,
		Security:    security,
		SNI:         strings.TrimSpace(v.SNI),
		Fingerprint: strings.TrimSpace(v.FP),
		ALPN:        splitCSV(v.ALPN),
		Path:        strings.TrimSpace(v.Path),
		HostHeader:  strings.TrimSpace(v.Host),
		ServiceName: serviceName,
		HeaderType:  strings.TrimSpace(v.Type),
	}, nil
}

func parseSS(raw string, idx int) (ServerNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ServerNode{}, err
	}

	name := decodeFragment(u.Fragment)

	// Вариант 1: SIP002 — ss://userinfo@host:port#name (или userinfo в Base64)
	if u.User != nil && u.Hostname() != "" && u.Port() != "" {
		port, pErr := strconv.Atoi(u.Port())
		if pErr != nil || port <= 0 {
			return ServerNode{}, fmt.Errorf("некорректный порт Shadowsocks")
		}

		var method, password string
		if pw, hasPW := u.User.Password(); hasPW {
			method = u.User.Username()
			password = pw
		} else {
			decoded, ok := tryDecodeBase64(u.User.Username())
			if !ok {
				return ServerNode{}, fmt.Errorf("некорректные учётные данные Shadowsocks")
			}
			parts := strings.SplitN(decoded, ":", 2)
			if len(parts) != 2 {
				return ServerNode{}, fmt.Errorf("некорректный формат method:password в Shadowsocks")
			}
			method, password = parts[0], parts[1]
		}

		if name == "" {
			name = fmt.Sprintf("SS %s:%d", u.Hostname(), port)
		}
		return ServerNode{
			ID:       makeNodeID(raw, idx),
			Name:     name,
			Protocol: "ss",
			Host:     u.Hostname(),
			Port:     port,
			RawURI:   raw,
			Method:   method,
			Password: password,
			Network:  "tcp",
			Security: "none",
		}, nil
	}

	// Вариант 2: Legacy — ss://base64(method:password@host:port)#name
	body := strings.TrimPrefix(raw, "ss://")
	body = strings.TrimPrefix(body, "SS://")
	if hashIdx := strings.IndexByte(body, '#'); hashIdx >= 0 {
		if name == "" {
			name = decodeFragment(body[hashIdx+1:])
		}
		body = body[:hashIdx]
	}
	if qIdx := strings.IndexByte(body, '?'); qIdx >= 0 {
		body = body[:qIdx]
	}

	decoded, ok := tryDecodeBase64(body)
	if !ok {
		return ServerNode{}, fmt.Errorf("не удалось декодировать Shadowsocks URI")
	}

	atIdx := strings.LastIndexByte(decoded, '@')
	if atIdx <= 0 {
		return ServerNode{}, fmt.Errorf("некорректный legacy Shadowsocks URI")
	}
	creds := decoded[:atIdx]
	addr := decoded[atIdx+1:]

	credParts := strings.SplitN(creds, ":", 2)
	if len(credParts) != 2 {
		return ServerNode{}, fmt.Errorf("некорректные метод/пароль Shadowsocks")
	}

	parsedAddr, pErr := url.Parse("tcp://" + addr)
	if pErr != nil || parsedAddr.Hostname() == "" || parsedAddr.Port() == "" {
		return ServerNode{}, fmt.Errorf("некорректный хост/порт Shadowsocks")
	}
	port, portErr := strconv.Atoi(parsedAddr.Port())
	if portErr != nil || port <= 0 {
		return ServerNode{}, fmt.Errorf("некорректный порт Shadowsocks")
	}

	if name == "" {
		name = fmt.Sprintf("SS %s:%d", parsedAddr.Hostname(), port)
	}
	return ServerNode{
		ID:       makeNodeID(raw, idx),
		Name:     name,
		Protocol: "ss",
		Host:     parsedAddr.Hostname(),
		Port:     port,
		RawURI:   raw,
		Method:   credParts[0],
		Password: credParts[1],
		Network:  "tcp",
		Security: "none",
	}, nil
}

func normalizeNetwork(netType string) string {
	n := strings.ToLower(strings.TrimSpace(netType))
	switch n {
	case "", "raw":
		return "tcp"
	case "tcp", "ws", "grpc", "httpupgrade", "xhttp":
		return n
	default:
		return n
	}
}

func decodeFragment(frag string) string {
	if frag == "" {
		return ""
	}
	decoded, err := url.QueryUnescape(frag)
	if err != nil {
		return strings.TrimSpace(frag)
	}
	return strings.TrimSpace(decoded)
}

func splitCSV(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseBoolFlag(vals ...string) bool {
	for _, v := range vals {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes":
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseAnyInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}
