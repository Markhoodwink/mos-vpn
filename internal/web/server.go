package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/browser"
	"github.com/Markhoodwink/mos-vpn/internal/cloud"
	"github.com/Markhoodwink/mos-vpn/internal/engine"
	"github.com/Markhoodwink/mos-vpn/internal/state"
	"github.com/Markhoodwink/mos-vpn/internal/sub"
	"github.com/Markhoodwink/mos-vpn/internal/sysproxy"
)

//go:embed static/*
var staticFS embed.FS

// Server обслуживает встроенный русский веб-интерфейс и HTTP API.
type Server struct {
	version      string
	engine       *engine.Manager
	store        *state.Store
	cloudSession *cloud.Session
	onExit       func()

	mu    sync.Mutex
	state state.AppState
	mux   *http.ServeMux
}

// NewServer создаёт HTTP-сервер панели управления MOS-VPN.
func NewServer(version string, eng *engine.Manager, store *state.Store, onExit func()) *Server {
	s := &Server{
		version:      version,
		engine:       eng,
		store:        store,
		cloudSession: cloud.NewSession(),
		onExit:       onExit,
		state:        state.AppState{DirectRU: true},
		mux:          http.NewServeMux(),
	}

	if store != nil {
		if st, err := store.Load(); err == nil {
			s.state = st
			if len(st.Servers) > 0 {
				eng.AddLog("info", fmt.Sprintf("Загружено сохранённых серверов: %d", len(st.Servers)))
			}
		} else {
			eng.AddLog("warn", fmt.Sprintf("Не удалось загрузить сохранённое состояние: %v", err))
		}
	}

	s.registerRoutes()
	return s
}

// Handler возвращает HTTP-обработчик сервера.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	subFS, err := fs.Sub(staticFS, "static")
	if err == nil {
		fileServer := http.FileServer(http.FS(subFS))
		s.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				fileServer.ServeHTTP(w, r)
				return
			}
			data, readErr := fs.ReadFile(subFS, "index.html")
			if readErr != nil {
				http.Error(w, "Интерфейс не найден", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(data)
		})
	}

	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("POST /api/subscription", s.handleSubscription)
	s.mux.HandleFunc("POST /api/subscription/refresh", s.handleSubscriptionRefresh)
	s.mux.HandleFunc("POST /api/ping", s.handlePing)
	s.mux.HandleFunc("POST /api/connect", s.handleConnect)
	s.mux.HandleFunc("POST /api/smart-connect", s.handleSmartConnect)
	s.mux.HandleFunc("POST /api/disconnect", s.handleDisconnect)
	s.mux.HandleFunc("POST /api/sysproxy", s.handleSysProxy)
	s.mux.HandleFunc("POST /api/settings", s.handleSettings)
	s.mux.HandleFunc("POST /api/favorites", s.handleFavorites)
	s.mux.HandleFunc("GET /api/ip", s.handleIP)
	s.mux.HandleFunc("POST /api/launch-browser", s.handleLaunchBrowser)
	s.mux.HandleFunc("GET /api/logs", s.handleLogs)
	s.mux.HandleFunc("GET /api/diagnostics", s.handleDiagnostics)
	s.mux.HandleFunc("POST /api/vault/export", s.handleVaultExport)
	s.mux.HandleFunc("POST /api/vault/import", s.handleVaultImport)
	s.mux.HandleFunc("POST /api/cloud/register", s.handleCloudRegister)
	s.mux.HandleFunc("POST /api/cloud/login", s.handleCloudLogin)
	s.mux.HandleFunc("POST /api/cloud/sync", s.handleCloudSync)
	s.mux.HandleFunc("POST /api/cloud/logout", s.handleCloudLogout)
	s.mux.HandleFunc("POST /api/wipe-exit", s.handleWipeExit)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "mos-vpn",
		"version": s.version,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	st := s.state
	s.mu.Unlock()

	engStatus := s.engine.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"version":                 s.version,
		"connected":               engStatus.Connected,
		"activeServer":            engStatus.ActiveServer,
		"startedAt":               engStatus.StartedAt,
		"httpProxy":               engStatus.HTTPProxy,
		"socksProxy":              engStatus.SOCKSProxy,
		"lastError":               engStatus.LastError,
		"has_subscription":        strings.TrimSpace(st.SubscriptionURL) != "",
		"servers":                 st.Servers,
		"selectedServerId":        st.SelectedServerID,
		"favorites":               nonNilStrings(st.Favorites),
		"sysProxyEnabled":         st.SysProxyEnabled,
		"directRu":                st.DirectRU,
		"debugLogs":               st.DebugLogs,
		"upstream_proxy":          st.UpstreamProxy,
		"detected_upstream_proxy": engine.RedactProxyURL(sysproxy.DetectUpstreamProxy()),
		"sysProxySupported":       sysproxy.IsSupported(),
		"sysProxyLabel":           sysproxy.PlatformLabel(),
		"cloud":                   s.cloudStatusPayload(st.CloudURL),
	})
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	raw := strings.TrimSpace(req.Input)
	if raw == "" {
		writeError(w, http.StatusBadRequest, "Вставьте ссылку подписки, ключ (vless://, trojan://, vmess://, ss://) или JSON-конфиг Xray")
		return
	}

	if strings.HasPrefix(strings.ToLower(raw), "happ://crypt") {
		s.engine.AddLog("warn", "Отклонена зашифрованная ссылка Happ (happ://crypt)")
		writeError(w, http.StatusBadRequest, sub.ErrHappEncrypted.Error())
		return
	}

	var (
		subHost string
		subURL  string
		content = raw
	)

	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		subURL = raw
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()

		body, host, err := sub.FetchSubscription(ctx, raw)
		if err != nil {
			s.engine.AddLog("error", fmt.Sprintf("Ошибка загрузки подписки: %v", err))
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		content = body
		subHost = host
	}

	servers, err := sub.ParseInput(content)
	if err != nil {
		s.engine.AddLog("error", fmt.Sprintf("Ошибка разбора серверов: %v", err))
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	s.state.SubscriptionURL = subURL
	s.state.SubscriptionHost = subHost
	s.state.Servers = servers
	s.state.SelectedServerID = servers[0].ID
	s.state.Favorites = filterFavoritesForServers(s.state.Favorites, servers)
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		if err := s.store.Save(stCopy); err != nil {
			s.engine.AddLog("warn", fmt.Sprintf("Не удалось сохранить список серверов: %v", err))
		}
	}

	s.engine.AddLog("info", fmt.Sprintf("Успешно загружено серверов: %d", len(servers)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"servers":          servers,
		"selectedServerId": stCopy.SelectedServerID,
		"favorites":        nonNilStrings(stCopy.Favorites),
		"has_subscription": strings.TrimSpace(stCopy.SubscriptionURL) != "",
		"count":            len(servers),
	})
}

func (s *Server) handleSubscriptionRefresh(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	rawURL := strings.TrimSpace(s.state.SubscriptionURL)
	s.mu.Unlock()

	if rawURL == "" {
		writeError(w, http.StatusBadRequest, "Нет сохранённой подписки для обновления")
		return
	}

	lower := strings.ToLower(rawURL)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		writeError(w, http.StatusBadRequest, "Сохранённая подписка не является HTTP(S)-ссылкой")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	body, host, err := sub.FetchSubscription(ctx, rawURL)
	if err != nil {
		s.engine.AddLog("error", fmt.Sprintf("Ошибка обновления подписки: %v", err))
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	servers, err := sub.ParseInput(body)
	if err != nil {
		s.engine.AddLog("error", fmt.Sprintf("Ошибка разбора серверов при обновлении: %v", err))
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	prevSelected := s.state.SelectedServerID
	nextSelected := servers[0].ID
	for _, srv := range servers {
		if srv.ID == prevSelected {
			nextSelected = prevSelected
			break
		}
	}
	s.state.SubscriptionHost = host
	s.state.Servers = servers
	s.state.SelectedServerID = nextSelected
	s.state.Favorites = filterFavoritesForServers(s.state.Favorites, servers)
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		if err := s.store.Save(stCopy); err != nil {
			s.engine.AddLog("warn", fmt.Sprintf("Не удалось сохранить обновлённый список серверов: %v", err))
		}
	}

	s.engine.AddLog("info", fmt.Sprintf("Подписка обновлена, загружено серверов: %d", len(servers)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"servers":          servers,
		"selectedServerId": stCopy.SelectedServerID,
		"favorites":        nonNilStrings(stCopy.Favorites),
		"has_subscription": true,
		"count":            len(servers),
	})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	servers := make([]sub.ServerNode, len(s.state.Servers))
	copy(servers, s.state.Servers)
	s.mu.Unlock()

	if len(servers) == 0 {
		writeError(w, http.StatusBadRequest, "Сначала загрузите список серверов")
		return
	}

	results := engine.MeasureLatency(r.Context(), servers)
	reachableCount := 0
	for _, res := range results {
		if res.Reachable {
			reachableCount++
		}
	}
	s.engine.AddLog("info", fmt.Sprintf("Проверка пинга завершена: доступно %d из %d", reachableCount, len(results)))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"results": results,
	})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID string `json:"serverId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	s.mu.Lock()
	targetID := strings.TrimSpace(req.ServerID)
	if targetID == "" {
		targetID = s.state.SelectedServerID
	}
	var selected *sub.ServerNode
	for i := range s.state.Servers {
		if s.state.Servers[i].ID == targetID {
			cp := s.state.Servers[i]
			selected = &cp
			break
		}
	}
	subHost := s.state.SubscriptionHost
	sysProxyWanted := s.state.SysProxyEnabled
	opts := sub.BuildOptions{
		DirectRU:      s.state.DirectRU,
		DebugLogs:     s.state.DebugLogs,
		UpstreamProxy: s.state.UpstreamProxy,
	}
	s.mu.Unlock()

	if selected == nil {
		writeError(w, http.StatusBadRequest, "Выбранный сервер не найден. Загрузите подписку заново.")
		return
	}

	if err := s.engine.StartWithOptions(*selected, subHost, opts); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var sysProxyWarning string
	if sysProxyWanted {
		if err := sysproxy.Enable(proxyCfg()); err != nil {
			sysProxyWarning = err.Error()
			s.engine.AddLog("warn", "Не удалось включить системный прокси: "+sysProxyWarning)
			sysProxyWanted = false
		} else {
			s.engine.AddLog("info", fmt.Sprintf("Системный прокси (%s) включён", sysproxy.PlatformLabel()))
		}
	}

	s.mu.Lock()
	s.state.SelectedServerID = selected.ID
	s.state.SysProxyEnabled = sysProxyWanted
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		_ = s.store.Save(stCopy)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"status":          s.engine.Status(),
		"sysProxyEnabled": sysProxyWanted,
		"warning":         sysProxyWarning,
	})
}

func (s *Server) handleSmartConnect(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	servers := make([]sub.ServerNode, len(s.state.Servers))
	copy(servers, s.state.Servers)
	favorites := append([]string(nil), s.state.Favorites...)
	subHost := s.state.SubscriptionHost
	sysProxyWanted := s.state.SysProxyEnabled
	opts := sub.BuildOptions{
		DirectRU:      s.state.DirectRU,
		DebugLogs:     s.state.DebugLogs,
		UpstreamProxy: s.state.UpstreamProxy,
	}
	s.mu.Unlock()

	if len(servers) == 0 {
		writeError(w, http.StatusBadRequest, "Сначала загрузите список серверов или импортируйте файл .mosvpn")
		return
	}

	res, err := s.engine.PickAndConnectBest(r.Context(), servers, engine.ConnectOptions{
		SubHost:     subHost,
		BuildOpts:   opts,
		FavoriteIDs: favorites,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	var sysProxyWarning string
	if sysProxyWanted {
		if err := sysproxy.Enable(proxyCfg()); err != nil {
			sysProxyWarning = err.Error()
			s.engine.AddLog("warn", "Не удалось включить системный прокси: "+sysProxyWarning)
			sysProxyWanted = false
		} else {
			s.engine.AddLog("info", fmt.Sprintf("Системный прокси (%s) включён", sysproxy.PlatformLabel()))
		}
	}

	s.mu.Lock()
	s.state.SelectedServerID = res.Server.ID
	s.state.SysProxyEnabled = sysProxyWanted
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		_ = s.store.Save(stCopy)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"server":          res.Server,
		"rttMs":           res.RTTMs,
		"attempts":        res.Attempts,
		"checked":         res.Checked,
		"pings":           res.Pings,
		"status":          s.engine.Status(),
		"sysProxyEnabled": sysProxyWanted,
		"warning":         sysProxyWarning,
	})
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if err := sysproxy.Disable(); err != nil {
		s.engine.AddLog("warn", fmt.Sprintf("Предупреждение при сбросе системного прокси: %v", err))
	}

	if err := s.engine.Stop(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.mu.Lock()
	wasSysProxy := s.state.SysProxyEnabled
	s.state.SysProxyEnabled = false
	stCopy := s.state
	s.mu.Unlock()

	if wasSysProxy {
		s.engine.AddLog("info", "Системный прокси автоматически отключён")
	}
	if s.store != nil {
		_ = s.store.Save(stCopy)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"status":          s.engine.Status(),
		"sysProxyEnabled": false,
	})
}

func (s *Server) handleSysProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	if req.Enabled {
		if !s.engine.Status().Connected {
			writeError(w, http.StatusBadRequest, "Сначала подключитесь к VPN-серверу, затем включайте системный прокси")
			return
		}
		if err := sysproxy.Enable(proxyCfg()); err != nil {
			s.engine.AddLog("warn", err.Error())
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.engine.AddLog("info", fmt.Sprintf("Системный прокси (%s) включён", sysproxy.PlatformLabel()))
	} else {
		if err := sysproxy.Disable(); err != nil {
			s.engine.AddLog("warn", err.Error())
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.engine.AddLog("info", fmt.Sprintf("Системный прокси (%s) отключён", sysproxy.PlatformLabel()))
	}

	s.mu.Lock()
	s.state.SysProxyEnabled = req.Enabled
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		_ = s.store.Save(stCopy)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"sysProxyEnabled": req.Enabled,
	})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DirectRU      *bool   `json:"directRu"`
		DebugLogs     *bool   `json:"debugLogs"`
		UpstreamProxy *string `json:"upstream_proxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	var normalizedUpstream string
	if req.UpstreamProxy != nil {
		var normErr error
		normalizedUpstream, _, _, _, _, normErr = sub.NormalizeUpstreamProxy(*req.UpstreamProxy)
		if normErr != nil {
			writeError(w, http.StatusBadRequest, normErr.Error())
			return
		}
	}

	s.mu.Lock()
	prevDirectRU := s.state.DirectRU
	prevUpstream := s.state.UpstreamProxy
	if req.DirectRU != nil {
		s.state.DirectRU = *req.DirectRU
	}
	if req.DebugLogs != nil {
		s.state.DebugLogs = *req.DebugLogs
	}
	if req.UpstreamProxy != nil {
		s.state.UpstreamProxy = normalizedUpstream
	}
	routingChanged := (s.state.DirectRU != prevDirectRU) || (s.state.UpstreamProxy != prevUpstream)
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		_ = s.store.Save(stCopy)
	}

	s.engine.SetDebugLogs(stCopy.DebugLogs)

	restarted := false
	engStatus := s.engine.Status()
	if engStatus.Connected && engStatus.ActiveServer != nil && routingChanged {
		opts := sub.BuildOptions{
			DirectRU:      stCopy.DirectRU,
			DebugLogs:     stCopy.DebugLogs,
			UpstreamProxy: stCopy.UpstreamProxy,
		}
		if err := s.engine.StartWithOptions(*engStatus.ActiveServer, stCopy.SubscriptionHost, opts); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Настройки сохранены, но не удалось перезапустить ядро Xray: %v", err))
			return
		}
		restarted = true
	}

	s.engine.AddLog("info", fmt.Sprintf("Настройки обновлены: обход .ru/.рф=%v, подробные логи=%v, внешний прокси=%s",
		stCopy.DirectRU, stCopy.DebugLogs, nonEmptyOrNone(engine.RedactProxyURL(stCopy.UpstreamProxy))))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"directRu":       stCopy.DirectRU,
		"debugLogs":      stCopy.DebugLogs,
		"upstream_proxy": stCopy.UpstreamProxy,
		"restarted":      restarted,
	})
}

func (s *Server) handleFavorites(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID   string `json:"server_id"`
		ServerIDCC string `json:"serverId"`
		Favorite   *bool  `json:"favorite"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	serverID := strings.TrimSpace(req.ServerID)
	if serverID == "" {
		serverID = strings.TrimSpace(req.ServerIDCC)
	}
	if serverID == "" {
		writeError(w, http.StatusBadRequest, "Не указан идентификатор сервера")
		return
	}

	s.mu.Lock()
	var foundName string
	found := false
	for _, srv := range s.state.Servers {
		if srv.ID == serverID {
			found = true
			foundName = srv.Name
			break
		}
	}
	if !found {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "Сервер не найден в списке")
		return
	}

	alreadyFav := false
	for _, id := range s.state.Favorites {
		if id == serverID {
			alreadyFav = true
			break
		}
	}

	wantFav := !alreadyFav
	if req.Favorite != nil {
		wantFav = *req.Favorite
	}

	nextFavs := make([]string, 0, len(s.state.Favorites)+1)
	for _, id := range s.state.Favorites {
		if id != serverID {
			nextFavs = append(nextFavs, id)
		}
	}
	if wantFav {
		nextFavs = append(nextFavs, serverID)
	}
	s.state.Favorites = nextFavs
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		if err := s.store.Save(stCopy); err != nil {
			s.engine.AddLog("warn", fmt.Sprintf("Не удалось сохранить избранные серверы: %v", err))
		}
	}

	if wantFav {
		s.engine.AddLog("info", fmt.Sprintf("Узел «%s» закреплён в избранном ★", foundName))
	} else {
		s.engine.AddLog("info", fmt.Sprintf("Узел «%s» убран из избранного", foundName))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"server_id": serverID,
		"favorite":  wantFav,
		"favorites": nonNilStrings(stCopy.Favorites),
	})
}

func (s *Server) handleIP(w http.ResponseWriter, r *http.Request) {
	st := s.engine.Status()
	if !st.Connected {
		writeError(w, http.StatusBadRequest, "VPN отключён. Подключитесь к серверу, чтобы проверить внешний IP через туннель.")
		return
	}

	proxyURL := fmt.Sprintf("http://%s:%d", sub.HTTPProxyAddr, sub.HTTPProxyPort)
	info, err := engine.CheckExternalIP(r.Context(), proxyURL)
	if err != nil {
		s.engine.AddLog("error", err.Error())
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	s.engine.AddLog("info", fmt.Sprintf("Внешний IP через VPN: %s (%s)", info.IP, info.Country))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"info": info,
	})
}

func (s *Server) handleLaunchBrowser(w http.ResponseWriter, r *http.Request) {
	st := s.engine.Status()
	if !st.Connected {
		writeError(w, http.StatusBadRequest, "Сначала нажмите «Подключить», чтобы запустить браузер через VPN")
		return
	}

	socksAddr := fmt.Sprintf("%s:%d", sub.SOCKSProxyAddr, sub.SOCKSProxyPort)
	label, err := browser.LaunchWithProxy(socksAddr)
	if err != nil {
		s.engine.AddLog("error", err.Error())
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.engine.AddLog("info", fmt.Sprintf("Запущен изолированный браузер %s через SOCKS5 %s", label, socksAddr))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"browser": label,
		"message": fmt.Sprintf("Браузер %s запущен через SOCKS5 %s с временным профилем", label, socksAddr),
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"logs": s.engine.Logs(),
	})
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	subURL := s.state.SubscriptionURL
	s.mu.Unlock()

	report := engine.RunDiagnostics(subURL, sysproxy.DetectUpstreamProxy(), browser.DetectBrowsers())
	s.engine.AddLog("info", "Выполнена диагностика школьной сети")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"report": report,
	})
}

func (s *Server) handleVaultExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pin string `json:"pin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	s.mu.Lock()
	servers := make([]sub.ServerNode, len(s.state.Servers))
	copy(servers, s.state.Servers)
	favorites := append([]string(nil), s.state.Favorites...)
	subURL := s.state.SubscriptionURL
	s.mu.Unlock()

	vaultBytes, err := sub.ExportVault(servers, subURL, req.Pin, favorites...)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if len(favorites) > 0 {
		s.engine.AddLog("info", fmt.Sprintf("Офлайн-сейф .mosvpn экспортирован (серверов: %d, избранных ★: %d)", len(servers), len(favorites)))
	} else {
		s.engine.AddLog("info", fmt.Sprintf("Офлайн-сейф .mosvpn экспортирован (серверов: %d)", len(servers)))
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mos-vpn-vault.mosvpn"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(vaultBytes)
}

func (s *Server) handleVaultImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pin  string          `json:"pin"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	trimmedData := strings.TrimSpace(string(req.Data))
	if trimmedData == "" || trimmedData == "null" {
		writeError(w, http.StatusBadRequest, "Выберите файл сейфа .mosvpn")
		return
	}

	vaultBytes := []byte(trimmedData)
	if strings.HasPrefix(trimmedData, `"`) {
		var asString string
		if err := json.Unmarshal(req.Data, &asString); err != nil {
			writeError(w, http.StatusBadRequest, "Повреждённые данные файла .mosvpn")
			return
		}
		vaultBytes = []byte(strings.TrimSpace(asString))
	}

	payload, err := sub.ImportVault(vaultBytes, req.Pin)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	subHost, _ := engine.ExtractSafeHost(payload.SubscriptionURL)
	importedFavs := filterFavoritesForServers(payload.Favorites, payload.Servers)

	s.mu.Lock()
	s.state.SubscriptionURL = payload.SubscriptionURL
	s.state.SubscriptionHost = subHost
	s.state.Servers = payload.Servers
	s.state.SelectedServerID = payload.Servers[0].ID
	s.state.Favorites = importedFavs
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		if err := s.store.Save(stCopy); err != nil {
			s.engine.AddLog("warn", fmt.Sprintf("Не удалось сохранить импортированные серверы: %v", err))
		}
	}

	if len(importedFavs) > 0 {
		s.engine.AddLog("info", fmt.Sprintf("Импортировано серверов из сейфа .mosvpn: %d (избранных ★: %d)", len(payload.Servers), len(importedFavs)))
	} else {
		s.engine.AddLog("info", fmt.Sprintf("Импортировано серверов из сейфа .mosvpn: %d", len(payload.Servers)))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"servers":          payload.Servers,
		"selectedServerId": stCopy.SelectedServerID,
		"favorites":        nonNilStrings(stCopy.Favorites),
		"has_subscription": strings.TrimSpace(stCopy.SubscriptionURL) != "",
		"count":            len(payload.Servers),
	})
}

func filterFavoritesForServers(favs []string, servers []sub.ServerNode) []string {
	if len(favs) == 0 || len(servers) == 0 {
		return nil
	}
	valid := make(map[string]bool, len(servers))
	for _, srv := range servers {
		valid[srv.ID] = true
	}
	seen := make(map[string]bool, len(favs))
	out := make([]string, 0, len(favs))
	for _, id := range favs {
		id = strings.TrimSpace(id)
		if id != "" && valid[id] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonEmptyOrNone(v string) string {
	if strings.TrimSpace(v) == "" {
		return "нет"
	}
	return v
}

func (s *Server) handleWipeExit(w http.ResponseWriter, r *http.Request) {
	if s.cloudSession != nil {
		s.cloudSession.Clear()
	}
	_ = sysproxy.Disable()
	_ = s.engine.Stop()
	_ = browser.CleanupProfile()

	if s.store != nil {
		if err := s.store.WipeAll(); err != nil {
			s.engine.AddLog("warn", fmt.Sprintf("Ошибка удаления данных: %v", err))
		}
	}

	s.mu.Lock()
	s.state = state.AppState{}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Все локальные данные удалены, системный прокси сброшен. Завершение работы...",
	})

	if s.onExit != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			s.onExit()
		}()
	}
}

func proxyCfg() sysproxy.Config {
	return sysproxy.Config{
		HTTPAddr:  fmt.Sprintf("%s:%d", sub.HTTPProxyAddr, sub.HTTPProxyPort),
		SOCKSAddr: fmt.Sprintf("%s:%d", sub.SOCKSProxyAddr, sub.SOCKSProxyPort),
	}
}
