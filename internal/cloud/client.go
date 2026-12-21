package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

const (
	// DefaultCloudURL — адрес официального облачного сервиса синхронизации MOS-VPN.
	DefaultCloudURL = "https://vpn.mark-kun.ru"
	requestTimeout  = 15 * time.Second
	maxResponseSize = 2 << 20
)

// NormalizeCloudURL нормализует базовый URL облачного сервера и проверяет схему http/https.
func NormalizeCloudURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultCloudURL, nil
	}
	trimmed = strings.TrimRight(trimmed, "/")
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("некорректный адрес облачного сервера")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("адрес облачного сервера должен начинаться с http:// или https://")
	}
	return trimmed, nil
}

// Client выполняет HTTPS-запросы к zero-knowledge бэкенду MOS-VPN Cloud.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// NewClient создаёт клиент облачного API с таймаутом 15 секунд и опциональным HTTP-прокси.
func NewClient(baseURL, upstreamProxy string) (*Client, error) {
	normURL, err := NormalizeCloudURL(baseURL)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		Proxy: nil,
	}
	trimmedProxy := strings.TrimSpace(upstreamProxy)
	if trimmedProxy != "" {
		normProxy, _, _, _, _, normErr := sub.NormalizeUpstreamProxy(trimmedProxy)
		if normErr != nil {
			return nil, fmt.Errorf("некорректный школьный HTTP-прокси: %w", normErr)
		}
		parsedProxy, parseErr := url.Parse(normProxy)
		if parseErr != nil {
			return nil, fmt.Errorf("некорректный школьный HTTP-прокси: %w", parseErr)
		}
		transport.Proxy = http.ProxyURL(parsedProxy)
	}

	return &Client{
		baseURL: normURL,
		httpClient: &http.Client{
			Timeout:   requestTimeout,
			Transport: transport,
		},
	}, nil
}

// BaseURL возвращает нормализованный базовый адрес облака.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// AuthResult описывает ответ сервера на регистрацию.
type AuthResult struct {
	OK        bool   `json:"ok"`
	Username  string `json:"username"`
	UpdatedAt string `json:"updated_at"`
	Error     string `json:"error,omitempty"`
}

// LoginResult описывает ответ сервера на вход.
type LoginResult struct {
	OK             bool            `json:"ok"`
	Username       string          `json:"username"`
	EncryptedVault json.RawMessage `json:"encrypted_vault"`
	UpdatedAt      string          `json:"updated_at"`
	Error          string          `json:"error,omitempty"`
}

// SaveResult описывает ответ сервера на сохранение облачного сейфа.
type SaveResult struct {
	OK        bool   `json:"ok"`
	UpdatedAt string `json:"updated_at"`
	Error     string `json:"error,omitempty"`
}

// Register создаёт новый аккаунт в облаке (опционально сразу с зашифрованным сейфом).
func (c *Client) Register(ctx context.Context, username, authKeyHex string, encryptedVault []byte, inviteCode string) (*AuthResult, error) {
	payload := map[string]any{
		"username": username,
		"auth_key": authKeyHex,
	}
	if len(bytes.TrimSpace(encryptedVault)) > 0 {
		payload["encrypted_vault"] = json.RawMessage(encryptedVault)
	}
	if code := strings.TrimSpace(inviteCode); code != "" {
		payload["invite_code"] = code
	}

	var res AuthResult
	if err := c.postJSON(ctx, "/api/auth/register", payload, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Login выполняет вход по username и auth_key и возвращает зашифрованный сейф.
func (c *Client) Login(ctx context.Context, username, authKeyHex string) (*LoginResult, error) {
	payload := map[string]any{
		"username": username,
		"auth_key": authKeyHex,
	}
	var res LoginResult
	if err := c.postJSON(ctx, "/api/auth/login", payload, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// SaveVault загружает обновлённый зашифрованный сейф в облачный аккаунт.
func (c *Client) SaveVault(ctx context.Context, username, authKeyHex string, encryptedVault []byte) (*SaveResult, error) {
	if len(bytes.TrimSpace(encryptedVault)) == 0 {
		return nil, fmt.Errorf("пустой зашифрованный сейф")
	}
	payload := map[string]any{
		"username":        username,
		"auth_key":        authKeyHex,
		"encrypted_vault": json.RawMessage(encryptedVault),
	}
	var res SaveResult
	if err := c.postJSON(ctx, "/api/vault/save", payload, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) postJSON(ctx context.Context, apiPath string, body any, out any) error {
	rawReq, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("ошибка формирования запроса к облаку")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+apiPath, bytes.NewReader(rawReq))
	if err != nil {
		return fmt.Errorf("ошибка создания запроса к облаку")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			return fmt.Errorf("облачный сервер не ответил вовремя (таймаут 15 сек). Проверьте интернет или школьный HTTP-прокси")
		}
		return fmt.Errorf("не удалось подключиться к облачному серверу (%s). Проверьте интернет или школьный HTTP-прокси", c.baseURL)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return fmt.Errorf("ошибка чтения ответа облачного сервера")
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &errEnv) == nil && strings.TrimSpace(errEnv.Error) != "" {
			return fmt.Errorf("%s", strings.TrimSpace(errEnv.Error))
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return fmt.Errorf("неверный логин или пароль")
		case http.StatusConflict:
			return fmt.Errorf("этот логин уже занят. Выберите другой или войдите в аккаунт")
		case http.StatusForbidden:
			return fmt.Errorf("доступ отклонён облачным сервером (код 403)")
		case http.StatusTooManyRequests:
			return fmt.Errorf("слишком много попыток входа. Повторите через 15 минут")
		default:
			return fmt.Errorf("облачный сервер вернул ошибку (код %d)", resp.StatusCode)
		}
	}

	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("получен некорректный ответ от облачного сервера")
	}
	return nil
}

// SessionInfo — публичное описание состояния облачной сессии для веб-интерфейса (без ключей).
type SessionInfo struct {
	LoggedIn  bool   `json:"logged_in"`
	Username  string `json:"username"`
	CloudURL  string `json:"cloud_url"`
	UpdatedAt string `json:"updated_at"`
}

// Session хранит учётные данные активной облачной сессии СТРОГО в RAM.
// Никогда не сериализуется в state.json.
type Session struct {
	mu         sync.RWMutex
	loggedIn   bool
	username   string
	cloudURL   string
	authKeyHex string
	encKey     []byte
	updatedAt  string
}

// NewSession создаёт пустую облачную сессию в оперативной памяти.
func NewSession() *Session {
	return &Session{}
}

// Set сохраняет активную сессию в RAM, копируя encKey и затирая предыдущий ключ.
func (s *Session) Set(username, cloudURL, authKeyHex string, encKey []byte, updatedAt string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ZeroBytes(s.encKey)
	cloned := make([]byte, len(encKey))
	copy(cloned, encKey)

	s.loggedIn = true
	s.username = username
	s.cloudURL = cloudURL
	s.authKeyHex = authKeyHex
	s.encKey = cloned
	s.updatedAt = updatedAt
}

// UpdateTimestamp обновляет отметку времени последней синхронизации.
func (s *Session) UpdateTimestamp(updatedAt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loggedIn && strings.TrimSpace(updatedAt) != "" {
		s.updatedAt = updatedAt
	}
}

// Info возвращает безопасный снимок состояния сессии для /api/status.
func (s *Session) Info(defaultURL string) SessionInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	urlVal := s.cloudURL
	if strings.TrimSpace(urlVal) == "" {
		urlVal = strings.TrimSpace(defaultURL)
	}
	if urlVal == "" {
		urlVal = DefaultCloudURL
	}
	if !s.loggedIn {
		return SessionInfo{
			LoggedIn: false,
			CloudURL: urlVal,
		}
	}
	return SessionInfo{
		LoggedIn:  true,
		Username:  s.username,
		CloudURL:  urlVal,
		UpdatedAt: s.updatedAt,
	}
}

// Credentials возвращает копию учётных данных из RAM (вызывающая сторона обязана занулить encKey).
func (s *Session) Credentials() (username, cloudURL, authKeyHex string, encKey []byte, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !s.loggedIn || len(s.encKey) == 0 {
		return "", "", "", nil, false
	}
	cloned := make([]byte, len(s.encKey))
	copy(cloned, s.encKey)
	return s.username, s.cloudURL, s.authKeyHex, cloned, true
}

// Clear обнуляет ключ шифрования в RAM и завершает локальную облачную сессию.
func (s *Session) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()

	ZeroBytes(s.encKey)
	s.encKey = nil
	s.authKeyHex = ""
	s.username = ""
	s.cloudURL = ""
	s.updatedAt = ""
	s.loggedIn = false
}
