package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/cloud"
	"github.com/Markhoodwink/mos-vpn/internal/engine"
	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

func (s *Server) cloudStatusPayload(savedCloudURL string) cloud.SessionInfo {
	if s.cloudSession == nil {
		return cloud.SessionInfo{
			LoggedIn: false,
			CloudURL: cloud.DefaultCloudURL,
		}
	}
	return s.cloudSession.Info(savedCloudURL)
}

func (s *Server) buildCloudVaultPayload() sub.VaultPayload {
	s.mu.Lock()
	defer s.mu.Unlock()

	serversCopy := make([]sub.ServerNode, len(s.state.Servers))
	copy(serversCopy, s.state.Servers)
	favsCopy := filterFavoritesForServers(s.state.Favorites, serversCopy)

	return sub.VaultPayload{
		Servers:         serversCopy,
		SubscriptionURL: strings.TrimSpace(s.state.SubscriptionURL),
		Favorites:       favsCopy,
		ExportedAt:      time.Now().UTC().Format(time.RFC3339),
	}
}

func (s *Server) handleCloudRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		CloudURL    string `json:"cloud_url"`
		InviteCode  string `json:"invite_code"`
		SaveCurrent *bool  `json:"save_current"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	normUser, err := cloud.NormalizeUsername(req.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len([]rune(req.Password)) < cloud.MinPasswordRunes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Пароль должен содержать минимум %d символов", cloud.MinPasswordRunes))
		return
	}

	s.mu.Lock()
	fallbackURL := s.state.CloudURL
	upstreamProxy := s.state.UpstreamProxy
	s.mu.Unlock()

	targetURL := strings.TrimSpace(req.CloudURL)
	if targetURL == "" {
		targetURL = fallbackURL
	}
	client, err := cloud.NewClient(targetURL, upstreamProxy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	authKeyHex, encKey, err := cloud.DeriveKeys(normUser, req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer cloud.ZeroBytes(encKey)

	saveCurrent := true
	if req.SaveCurrent != nil {
		saveCurrent = *req.SaveCurrent
	}

	var encVault []byte
	savedServers := 0
	if saveCurrent {
		payload := s.buildCloudVaultPayload()
		if len(payload.Servers) > 0 || payload.SubscriptionURL != "" {
			encVault, err = cloud.EncryptCloudVault(payload, encKey)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			savedServers = len(payload.Servers)
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	res, err := client.Register(ctx, normUser, authKeyHex, encVault, req.InviteCode)
	if err != nil {
		s.engine.AddLog("warn", fmt.Sprintf("Облачная регистрация @%s не удалась: %v", normUser, err))
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.cloudSession.Set(res.Username, client.BaseURL(), authKeyHex, encKey, res.UpdatedAt)

	s.mu.Lock()
	s.state.CloudURL = client.BaseURL()
	stCopy := s.state
	s.mu.Unlock()
	if s.store != nil {
		_ = s.store.Save(stCopy)
	}

	if savedServers > 0 {
		s.engine.AddLog("info", fmt.Sprintf("Создан облачный аккаунт @%s (сохранено серверов: %d)", res.Username, savedServers))
	} else {
		s.engine.AddLog("info", fmt.Sprintf("Создан облачный аккаунт @%s", res.Username))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"cloud":         s.cloudSession.Info(stCopy.CloudURL),
		"saved_servers": savedServers,
		"updated_at":    res.UpdatedAt,
	})
}

func (s *Server) handleCloudLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		CloudURL string `json:"cloud_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Некорректный формат запроса")
		return
	}

	normUser, err := cloud.NormalizeUsername(req.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Password) == 0 {
		writeError(w, http.StatusBadRequest, "Введите пароль облачного аккаунта")
		return
	}

	s.mu.Lock()
	fallbackURL := s.state.CloudURL
	upstreamProxy := s.state.UpstreamProxy
	s.mu.Unlock()

	targetURL := strings.TrimSpace(req.CloudURL)
	if targetURL == "" {
		targetURL = fallbackURL
	}
	client, err := cloud.NewClient(targetURL, upstreamProxy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	authKeyHex, encKey, err := cloud.DeriveKeys(normUser, req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer cloud.ZeroBytes(encKey)

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	res, err := client.Login(ctx, normUser, authKeyHex)
	if err != nil {
		s.engine.AddLog("warn", fmt.Sprintf("Ошибка входа в облако @%s: %v", normUser, err))
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	trimmedVault := bytes.TrimSpace(res.EncryptedVault)
	hasVault := len(trimmedVault) > 0 && string(trimmedVault) != "null"

	var payload sub.VaultPayload
	if hasVault {
		payload, err = cloud.DecryptCloudVault(trimmedVault, encKey)
		if err != nil {
			s.engine.AddLog("error", fmt.Sprintf("Не удалось расшифровать облачный сейф @%s", normUser))
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	s.mu.Lock()
	s.state.CloudURL = client.BaseURL()
	if hasVault && (len(payload.Servers) > 0 || strings.TrimSpace(payload.SubscriptionURL) != "") {
		subHost, _ := engine.ExtractSafeHost(payload.SubscriptionURL)
		s.state.SubscriptionURL = strings.TrimSpace(payload.SubscriptionURL)
		s.state.SubscriptionHost = subHost
		s.state.Servers = payload.Servers
		if len(payload.Servers) > 0 {
			s.state.SelectedServerID = payload.Servers[0].ID
		} else {
			s.state.SelectedServerID = ""
		}
		s.state.Favorites = filterFavoritesForServers(payload.Favorites, payload.Servers)
	}
	stCopy := s.state
	s.mu.Unlock()

	if s.store != nil {
		if saveErr := s.store.Save(stCopy); saveErr != nil {
			s.engine.AddLog("warn", fmt.Sprintf("Не удалось сохранить данные из облака: %v", saveErr))
		}
	}

	s.cloudSession.Set(res.Username, client.BaseURL(), authKeyHex, encKey, res.UpdatedAt)

	if hasVault {
		s.engine.AddLog("info", fmt.Sprintf("Вход в облако @%s: загружено серверов %d (избранных ★: %d)", res.Username, len(payload.Servers), len(stCopy.Favorites)))
	} else {
		s.engine.AddLog("info", fmt.Sprintf("Вход в облако @%s выполнен (сейф пока пуст)", res.Username))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"cloud":            s.cloudSession.Info(stCopy.CloudURL),
		"servers":          stCopy.Servers,
		"selectedServerId": stCopy.SelectedServerID,
		"subscriptionUrl":  stCopy.SubscriptionURL,
		"favorites":        nonNilStrings(stCopy.Favorites),
		"servers_count":    len(payload.Servers),
		"has_subscription": strings.TrimSpace(payload.SubscriptionURL) != "",
		"updated_at":       res.UpdatedAt,
	})
}

func (s *Server) handleCloudSync(w http.ResponseWriter, r *http.Request) {
	username, cloudURL, authKeyHex, encKey, ok := s.cloudSession.Credentials()
	if !ok {
		writeError(w, http.StatusUnauthorized, "Сначала войдите в облачный аккаунт")
		return
	}
	defer cloud.ZeroBytes(encKey)

	payload := s.buildCloudVaultPayload()
	if len(payload.Servers) == 0 && payload.SubscriptionURL == "" {
		writeError(w, http.StatusBadRequest, "Нет данных для сохранения в облако — сначала загрузите подписку или файл .mosvpn")
		return
	}

	encVault, err := cloud.EncryptCloudVault(payload, encKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.mu.Lock()
	upstreamProxy := s.state.UpstreamProxy
	savedURL := s.state.CloudURL
	s.mu.Unlock()

	client, err := cloud.NewClient(cloudURL, upstreamProxy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	res, err := client.SaveVault(ctx, username, authKeyHex, encVault)
	if err != nil {
		s.engine.AddLog("warn", fmt.Sprintf("Ошибка синхронизации облачного сейфа @%s: %v", username, err))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	s.cloudSession.UpdateTimestamp(res.UpdatedAt)
	s.engine.AddLog("info", fmt.Sprintf("Облачный сейф обновлён (серверов: %d, избранных ★: %d)", len(payload.Servers), len(payload.Favorites)))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"cloud":         s.cloudSession.Info(savedURL),
		"servers_count": len(payload.Servers),
		"updated_at":    res.UpdatedAt,
	})
}

func (s *Server) handleCloudLogout(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	savedURL := s.state.CloudURL
	s.mu.Unlock()

	prev := s.cloudSession.Info(savedURL)
	s.cloudSession.Clear()
	if prev.LoggedIn && prev.Username != "" {
		s.engine.AddLog("info", fmt.Sprintf("Выход из облачного аккаунта @%s (данные в облаке сохранены)", prev.Username))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"cloud": s.cloudSession.Info(savedURL),
	})
}
