package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Markhoodwink/mos-vpn/internal/engine"
	"github.com/Markhoodwink/mos-vpn/internal/state"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	store := state.NewStoreWithDir(t.TempDir())
	mgr := engine.NewManager()
	return NewServer("0.5.2", mgr, store, nil)
}

func TestAPIHealthAndStatus(t *testing.T) {
	srv := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", rec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if health["ok"] != true || health["version"] != "0.5.2" {
		t.Fatalf("unexpected health payload: %+v", health)
	}

	reqStatus := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	recStatus := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status, got %d", recStatus.Code)
	}
}

func TestAPISubscriptionValidationAndParsing(t *testing.T) {
	srv := newTestServer(t)

	// 1. Пустой ввод
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewBufferString(`{"input":""}`))
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty subscription, got %d", rec.Code)
	}

	// 2. Зашифрованная ссылка Happ
	recHapp := httptest.NewRecorder()
	reqHapp := httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewBufferString(`{"input":"happ://crypt3/Secret"}`))
	srv.Handler().ServeHTTP(recHapp, reqHapp)
	if recHapp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on happ://crypt, got %d", recHapp.Code)
	}

	// 3. Корректная ссылка VLESS
	validURI := `{"input":"vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=tls&type=tcp#SchoolTest"}`
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewBufferString(validURI))
	srv.Handler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid VLESS, got %d: %s", recOK.Code, recOK.Body.String())
	}

	// 4. Ошибка подключения к несуществующему ID
	recConn := httptest.NewRecorder()
	reqConn := httptest.NewRequest(http.MethodPost, "/api/connect", bytes.NewBufferString(`{"serverId":"missing-id"}`))
	srv.Handler().ServeHTTP(recConn, reqConn)
	if recConn.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing serverId, got %d", recConn.Code)
	}

	// 5. Проверка IP при отключённом VPN
	recIP := httptest.NewRecorder()
	reqIP := httptest.NewRequest(http.MethodGet, "/api/ip", nil)
	srv.Handler().ServeHTTP(recIP, reqIP)
	if recIP.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on /api/ip while disconnected, got %d", recIP.Code)
	}

	// 6. Обновление настроек directRu и debugLogs
	recSet := httptest.NewRecorder()
	reqSet := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(`{"directRu":false,"debugLogs":true}`))
	srv.Handler().ServeHTTP(recSet, reqSet)
	if recSet.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/settings, got %d: %s", recSet.Code, recSet.Body.String())
	}
	var setResp map[string]any
	if err := json.Unmarshal(recSet.Body.Bytes(), &setResp); err != nil {
		t.Fatalf("unmarshal settings response: %v", err)
	}
	if setResp["directRu"] != false || setResp["debugLogs"] != true {
		t.Fatalf("unexpected settings response: %+v", setResp)
	}
}

func TestEmbeddedWebUISelfContained(t *testing.T) {
	srv := newTestServer(t)

	// Проверка главной HTML-страницы
	recHTML := httptest.NewRecorder()
	reqHTML := httptest.NewRequest(http.MethodGet, "/", nil)
	srv.Handler().ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", recHTML.Code)
	}
	htmlBody := recHTML.Body.String()
	for _, want := range []string{
		"MOS-VPN",
		"v0.5.2",
		"refreshSubBtn",
		"replaceSubBtn",
		"cancelReplaceSubBtn",
		"Обновить",
		"Заменить",
		"exportVaultBtn",
		"importVaultBtn",
		"cloudBtn",
		"Войти в облако",
		"cloudModal",
		"smartConnectBtn",
		"favFilterChip",
		"Только избранные",
		"runDiagBtn",
		"upstreamProxyInput",
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("expected %q in index.html", want)
		}
	}
	if strings.Contains(htmlBody, "toggleSubBlurBtn") {
		t.Fatal("index.html must not contain the reveal/unblur button for exposing the saved subscription URL")
	}
	for _, forbidden := range []string{"fonts.googleapis.com", "fonts.gstatic.com", "cdn.jsdelivr.net", "unpkg.com"} {
		if strings.Contains(strings.ToLower(htmlBody), forbidden) {
			t.Fatalf("index.html must be 100%% offline, found forbidden external link %q", forbidden)
		}
	}

	// Проверка CSS (style.css и components.css)
	for _, cssPath := range []string{"/style.css", "/components.css"} {
		recCSS := httptest.NewRecorder()
		reqCSS := httptest.NewRequest(http.MethodGet, cssPath, nil)
		srv.Handler().ServeHTTP(recCSS, reqCSS)
		if recCSS.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", cssPath, recCSS.Code)
		}
		cssBody := strings.ToLower(recCSS.Body.String())
		if strings.Contains(cssBody, "fonts.googleapis.com") || strings.Contains(cssBody, "http://") || strings.Contains(cssBody, "https://") {
			t.Fatalf("%s must not reference external URLs or Google Fonts", cssPath)
		}
	}

	// Проверка JS (app.js и cloud.js)
	for _, jsPath := range []string{"/app.js", "/cloud.js"} {
		recJS := httptest.NewRecorder()
		reqJS := httptest.NewRequest(http.MethodGet, jsPath, nil)
		srv.Handler().ServeHTTP(recJS, reqJS)
		if recJS.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", jsPath, recJS.Code)
		}
		jsBody := strings.ToLower(recJS.Body.String())
		for _, forbidden := range []string{"fonts.googleapis.com", "fonts.gstatic.com", "cdn.jsdelivr.net", "unpkg.com"} {
			if strings.Contains(jsBody, forbidden) {
				t.Fatalf("%s must be 100%% offline, found forbidden CDN %q", jsPath, forbidden)
			}
		}
	}
}

func TestAPIVaultExportImportRoundTrip(t *testing.T) {
	srcSrv := newTestServer(t)

	validURI := `{"input":"vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=tls&type=tcp#VaultNode"}`
	recSub := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recSub, httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewBufferString(validURI)))
	if recSub.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/subscription, got %d", recSub.Code)
	}

	recExp := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recExp, httptest.NewRequest(http.MethodPost, "/api/vault/export", bytes.NewBufferString(`{"pin":"7391"}`)))
	if recExp.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/vault/export, got %d: %s", recExp.Code, recExp.Body.String())
	}
	vaultJSON := recExp.Body.String()
	if !strings.Contains(vaultJSON, `"mos-vpn-vault-v1"`) {
		t.Fatalf("expected mos-vpn-vault-v1 format, got: %s", vaultJSON)
	}

	dstSrv := newTestServer(t)

	// Неверный PIN -> 400
	badReqPayload, _ := json.Marshal(map[string]string{"pin": "0000", "data": vaultJSON})
	recBad := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/vault/import", bytes.NewReader(badReqPayload)))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrong PIN import, got %d", recBad.Code)
	}

	// Верный PIN -> 200 и восстановление серверов
	okReqPayload, _ := json.Marshal(map[string]string{"pin": "7391", "data": vaultJSON})
	recImp := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recImp, httptest.NewRequest(http.MethodPost, "/api/vault/import", bytes.NewReader(okReqPayload)))
	if recImp.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/vault/import, got %d: %s", recImp.Code, recImp.Body.String())
	}
	var impResp map[string]any
	if err := json.Unmarshal(recImp.Body.Bytes(), &impResp); err != nil {
		t.Fatalf("unmarshal import response: %v", err)
	}
	if impResp["count"] != float64(1) {
		t.Fatalf("expected count=1 after vault import, got %+v", impResp)
	}
}

func TestAPIDiagnosticsAndUpstreamProxySettings(t *testing.T) {
	srv := newTestServer(t)

	// Валидное обновление upstream_proxy
	recSet := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSet, httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(`{"upstream_proxy":"http://10.0.0.2:3128"}`)))
	if recSet.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/settings upstream_proxy, got %d: %s", recSet.Code, recSet.Body.String())
	}

	// Loopback прокси должен отклоняться
	recBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(`{"upstream_proxy":"http://127.0.0.1:10809"}`)))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on loopback upstream_proxy, got %d", recBad.Code)
	}

	// Проверка /api/status возвращает upstream_proxy
	recStatus := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recStatus.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status, got %d", recStatus.Code)
	}
	var stResp map[string]any
	if err := json.Unmarshal(recStatus.Body.Bytes(), &stResp); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if stResp["upstream_proxy"] != "http://10.0.0.2:3128" {
		t.Fatalf("expected upstream_proxy in /api/status, got %+v", stResp["upstream_proxy"])
	}

	// Проверка /api/diagnostics
	recDiag := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDiag, httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil))
	if recDiag.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/diagnostics, got %d: %s", recDiag.Code, recDiag.Body.String())
	}
	var diagResp struct {
		OK     bool `json:"ok"`
		Report struct {
			Summary string `json:"summary"`
		} `json:"report"`
	}
	if err := json.Unmarshal(recDiag.Body.Bytes(), &diagResp); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if !diagResp.OK || !strings.Contains(diagResp.Report.Summary, "MOS-VPN Диагностика сети") {
		t.Fatalf("unexpected diagnostics summary: %+v", diagResp)
	}
}

func TestAPIFavoritesAndVaultPersistence(t *testing.T) {
	srcSrv := newTestServer(t)

	// Загружаем 2 сервера (российский и норвежский).
	subInput := `{"input":"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:2053?security=tls&type=grpc#Norway05X\nvless://11111111-2222-3333-4444-555555555555@198.51.100.2:443?security=tls&type=tcp#GermanyTLS"}`
	recSub := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recSub, httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewBufferString(subInput)))
	if recSub.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/subscription, got %d: %s", recSub.Code, recSub.Body.String())
	}
	var subResp struct {
		Servers []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(recSub.Body.Bytes(), &subResp); err != nil || len(subResp.Servers) != 2 {
		t.Fatalf("expected 2 parsed servers, err=%v resp=%s", err, recSub.Body.String())
	}
	noID := subResp.Servers[0].ID

	// Закрепляем в избранном через POST /api/favorites.
	favBody, _ := json.Marshal(map[string]any{"server_id": noID, "favorite": true})
	recFav := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recFav, httptest.NewRequest(http.MethodPost, "/api/favorites", bytes.NewReader(favBody)))
	if recFav.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/favorites, got %d: %s", recFav.Code, recFav.Body.String())
	}
	var favResp struct {
		OK        bool     `json:"ok"`
		Favorite  bool     `json:"favorite"`
		Favorites []string `json:"favorites"`
	}
	if err := json.Unmarshal(recFav.Body.Bytes(), &favResp); err != nil {
		t.Fatalf("unmarshal favorites response: %v", err)
	}
	if !favResp.OK || !favResp.Favorite || len(favResp.Favorites) != 1 || favResp.Favorites[0] != noID {
		t.Fatalf("unexpected favorites response: %+v", favResp)
	}

	// GET /api/status должен содержать favorites.
	recStatus := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var stResp struct {
		Favorites []string `json:"favorites"`
	}
	if err := json.Unmarshal(recStatus.Body.Bytes(), &stResp); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if len(stResp.Favorites) != 1 || stResp.Favorites[0] != noID {
		t.Fatalf("expected favorites [%s] in /api/status, got %v", noID, stResp.Favorites)
	}

	// Экспорт и импорт .mosvpn должны сохранять избранные узлы.
	recExp := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recExp, httptest.NewRequest(http.MethodPost, "/api/vault/export", bytes.NewBufferString(`{"pin":"5566"}`)))
	if recExp.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/vault/export, got %d", recExp.Code)
	}

	dstSrv := newTestServer(t)
	impPayload, _ := json.Marshal(map[string]string{"pin": "5566", "data": recExp.Body.String()})
	recImp := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recImp, httptest.NewRequest(http.MethodPost, "/api/vault/import", bytes.NewReader(impPayload)))
	if recImp.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/vault/import, got %d: %s", recImp.Code, recImp.Body.String())
	}
	var impResp struct {
		Favorites []string `json:"favorites"`
	}
	if err := json.Unmarshal(recImp.Body.Bytes(), &impResp); err != nil {
		t.Fatalf("unmarshal import response: %v", err)
	}
	if len(impResp.Favorites) != 1 || impResp.Favorites[0] != noID {
		t.Fatalf("expected favorites [%s] restored from .mosvpn, got %v", noID, impResp.Favorites)
	}

	// Toggle без поля favorite должен убрать узел из избранного.
	toggleBody, _ := json.Marshal(map[string]any{"server_id": noID})
	recToggle := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recToggle, httptest.NewRequest(http.MethodPost, "/api/favorites", bytes.NewReader(toggleBody)))
	if recToggle.Code != http.StatusOK {
		t.Fatalf("expected 200 on toggle /api/favorites, got %d", recToggle.Code)
	}
	var togResp struct {
		Favorite  bool     `json:"favorite"`
		Favorites []string `json:"favorites"`
	}
	if err := json.Unmarshal(recToggle.Body.Bytes(), &togResp); err != nil {
		t.Fatalf("unmarshal toggle response: %v", err)
	}
	if togResp.Favorite || len(togResp.Favorites) != 0 {
		t.Fatalf("expected favorite removed after toggle, got %+v", togResp)
	}
}

func TestAPICloudRegisterLoginSyncLogoutAndWipe(t *testing.T) {
	type mockUser struct {
		authKey string
		vault   json.RawMessage
		updated string
	}
	var (
		mu    sync.Mutex
		users = map[string]*mockUser{}
	)
	mockCloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var username, authKey string
		_ = json.Unmarshal(body["username"], &username)
		_ = json.Unmarshal(body["auth_key"], &authKey)
		w.Header().Set("Content-Type", "application/json")

		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/auth/register":
			if _, exists := users[username]; exists {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"ok":false,"error":"Этот логин уже занят"}`))
				return
			}
			u := &mockUser{authKey: authKey, vault: body["encrypted_vault"], updated: "2026-12-21T15:00:00Z"}
			users[username] = u
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "username": username, "updated_at": u.updated})
		case "/api/auth/login":
			u, exists := users[username]
			if !exists || u.authKey != authKey {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ok":false,"error":"Неверный логин или пароль"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "username": username, "encrypted_vault": u.vault, "updated_at": u.updated})
		case "/api/vault/save":
			u, exists := users[username]
			if !exists || u.authKey != authKey {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ok":false,"error":"Неверный логин или пароль"}`))
				return
			}
			u.vault = body["encrypted_vault"]
			u.updated = "2026-12-21T15:05:00Z"
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "updated_at": u.updated})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockCloud.Close()

	srcDir := t.TempDir()
	srcSrv := NewServer("0.5.2", engine.NewManager(), state.NewStoreWithDir(srcDir), nil)

	// Загружаем подписку (серверы) и закрепляем избранное.
	subInput := `{"input":"vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&type=tcp#CloudDE\nvless://11111111-2222-3333-4444-555555555555@198.51.100.11:2053?security=tls&type=grpc#CloudNO"}`
	recSub := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recSub, httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewBufferString(subInput)))
	if recSub.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/subscription, got %d", recSub.Code)
	}
	var subResp struct {
		Servers []struct {
			ID string `json:"id"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(recSub.Body.Bytes(), &subResp); err != nil || len(subResp.Servers) != 2 {
		t.Fatalf("expected 2 servers, err=%v", err)
	}
	favBody, _ := json.Marshal(map[string]any{"server_id": subResp.Servers[1].ID, "favorite": true})
	recFav := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recFav, httptest.NewRequest(http.MethodPost, "/api/favorites", bytes.NewReader(favBody)))
	if recFav.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/favorites, got %d", recFav.Code)
	}

	// Регистрируем облачный аккаунт с сохранением текущих данных.
	const pass = "SchoolPass123"
	regBody, _ := json.Marshal(map[string]any{
		"username":     "mark_cloud",
		"password":     pass,
		"cloud_url":    mockCloud.URL,
		"save_current": true,
	})
	recReg := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recReg, httptest.NewRequest(http.MethodPost, "/api/cloud/register", bytes.NewReader(regBody)))
	if recReg.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/cloud/register, got %d: %s", recReg.Code, recReg.Body.String())
	}

	// Проверяем state.json на диске: НИКАКИХ паролей или ключей.
	stateBytes, err := os.ReadFile(filepath.Join(srcDir, "state.json"))
	if err != nil {
		t.Fatalf("expected state.json to exist: %v", err)
	}
	stateStr := string(stateBytes)
	for _, forbidden := range []string{pass, "auth_key", "authKey", "enc_key", "encKey"} {
		if strings.Contains(stateStr, forbidden) {
			t.Fatalf("state.json must never persist %q!", forbidden)
		}
	}

	// /api/status должен сообщать cloud.logged_in = true.
	recStatus := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var stResp struct {
		Cloud struct {
			LoggedIn bool   `json:"logged_in"`
			Username string `json:"username"`
			CloudURL string `json:"cloud_url"`
		} `json:"cloud"`
	}
	if err := json.Unmarshal(recStatus.Body.Bytes(), &stResp); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !stResp.Cloud.LoggedIn || stResp.Cloud.Username != "mark_cloud" || stResp.Cloud.CloudURL != mockCloud.URL {
		t.Fatalf("unexpected cloud status: %+v", stResp.Cloud)
	}

	// На втором "школьном" клиенте входим в аккаунт и проверяем восстановление серверов и избранного.
	dstSrv := NewServer("0.5.2", engine.NewManager(), state.NewStoreWithDir(t.TempDir()), nil)
	loginBody, _ := json.Marshal(map[string]any{
		"username":  "mark_cloud",
		"password":  pass,
		"cloud_url": mockCloud.URL,
	})
	recLogin := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recLogin, httptest.NewRequest(http.MethodPost, "/api/cloud/login", bytes.NewReader(loginBody)))
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/cloud/login, got %d: %s", recLogin.Code, recLogin.Body.String())
	}
	var loginResp struct {
		ServersCount int      `json:"servers_count"`
		Favorites    []string `json:"favorites"`
	}
	if err := json.Unmarshal(recLogin.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("unmarshal login response: %v", err)
	}
	if loginResp.ServersCount != 2 || len(loginResp.Favorites) != 1 || loginResp.Favorites[0] != subResp.Servers[1].ID {
		t.Fatalf("unexpected login restore payload: %+v", loginResp)
	}

	// Обновляем избранное и синхронизируем без повторного ввода пароля.
	favBody2, _ := json.Marshal(map[string]any{"server_id": subResp.Servers[0].ID, "favorite": true})
	dstSrv.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/favorites", bytes.NewReader(favBody2)))
	recSync := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recSync, httptest.NewRequest(http.MethodPost, "/api/cloud/sync", bytes.NewBufferString(`{}`)))
	if recSync.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/cloud/sync, got %d: %s", recSync.Code, recSync.Body.String())
	}

	// Выход очищает RAM-сессию, повторный /api/cloud/sync возвращает 401.
	recLogout := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recLogout, httptest.NewRequest(http.MethodPost, "/api/cloud/logout", bytes.NewBufferString(`{}`)))
	if recLogout.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/cloud/logout, got %d", recLogout.Code)
	}
	recSyncAfter := httptest.NewRecorder()
	dstSrv.Handler().ServeHTTP(recSyncAfter, httptest.NewRequest(http.MethodPost, "/api/cloud/sync", bytes.NewBufferString(`{}`)))
	if recSyncAfter.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/cloud/sync after logout, got %d", recSyncAfter.Code)
	}

	// wipe-exit на srcSrv очищает RAM-сессию, но НЕ удаляет облачный аккаунт.
	recWipe := httptest.NewRecorder()
	srcSrv.Handler().ServeHTTP(recWipe, httptest.NewRequest(http.MethodPost, "/api/wipe-exit", bytes.NewBufferString(`{}`)))
	if recWipe.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/wipe-exit, got %d", recWipe.Code)
	}
	if srcSrv.cloudSession.Info("").LoggedIn {
		t.Fatal("expected cloud session cleared after wipe-exit")
	}
	mu.Lock()
	_, stillExists := users["mark_cloud"]
	mu.Unlock()
	if !stillExists {
		t.Fatal("wipe-exit must NOT delete the remote cloud account")
	}
}

func TestAPISubscriptionZeroExposureAndRefresh(t *testing.T) {
	srv := newTestServer(t)

	// Без сохранённой подписки /api/subscription/refresh должен вернуть 400.
	recEmpty := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEmpty, httptest.NewRequest(http.MethodPost, "/api/subscription/refresh", bytes.NewBufferString(`{}`)))
	if recEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on /api/subscription/refresh without saved sub, got %d", recEmpty.Code)
	}
	if !strings.Contains(recEmpty.Body.String(), "Нет сохранённой подписки для обновления") {
		t.Fatalf("expected clear Russian error, got %s", recEmpty.Body.String())
	}

	var hits int
	mockSub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if hits == 1 {
			_, _ = w.Write([]byte("vless://11111111-2222-3333-4444-555555555555@198.51.100.20:443?security=tls&type=tcp#SubNode1"))
			return
		}
		_, _ = w.Write([]byte("vless://11111111-2222-3333-4444-555555555555@198.51.100.20:443?security=tls&type=tcp#SubNode1\nvless://11111111-2222-3333-4444-555555555555@198.51.100.21:443?security=tls&type=tcp#SubNode2"))
	}))
	defer mockSub.Close()

	secretToken := "super-secret-sub-token-987654"
	secretURL := mockSub.URL + "/sub/" + secretToken

	subReqBody, _ := json.Marshal(map[string]string{"input": secretURL})
	recSub := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSub, httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewReader(subReqBody)))
	if recSub.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/subscription, got %d: %s", recSub.Code, recSub.Body.String())
	}
	if strings.Contains(recSub.Body.String(), secretToken) || strings.Contains(recSub.Body.String(), "subscriptionUrl") {
		t.Fatalf("POST /api/subscription leaked subscription URL: %s", recSub.Body.String())
	}

	// GET /api/status должен вернуть has_subscription: true и НЕ содержать секретный URL/токен.
	recStatus := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recStatus.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status, got %d", recStatus.Code)
	}
	statusBody := recStatus.Body.String()
	if strings.Contains(statusBody, secretToken) || strings.Contains(statusBody, secretURL) || strings.Contains(statusBody, "subscriptionUrl") {
		t.Fatalf("GET /api/status leaked subscription URL: %s", statusBody)
	}
	var stResp struct {
		HasSubscription bool `json:"has_subscription"`
	}
	if err := json.Unmarshal(recStatus.Body.Bytes(), &stResp); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !stResp.HasSubscription {
		t.Fatal("expected has_subscription=true in GET /api/status")
	}

	// Закрепляем первый сервер в избранном, чтобы убедиться, что refresh сохраняет избранное.
	var subResp struct {
		Servers []struct {
			ID string `json:"id"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(recSub.Body.Bytes(), &subResp); err != nil || len(subResp.Servers) != 1 {
		t.Fatalf("expected 1 server from initial sub, err=%v", err)
	}
	favBody, _ := json.Marshal(map[string]any{"server_id": subResp.Servers[0].ID, "favorite": true})
	recFav := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recFav, httptest.NewRequest(http.MethodPost, "/api/favorites", bytes.NewReader(favBody)))
	if recFav.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/favorites, got %d", recFav.Code)
	}

	// POST /api/subscription/refresh должен обновить список серверов без раскрытия ссылки и сохранить избранное.
	recRef := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRef, httptest.NewRequest(http.MethodPost, "/api/subscription/refresh", bytes.NewBufferString(`{}`)))
	if recRef.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/subscription/refresh, got %d: %s", recRef.Code, recRef.Body.String())
	}
	refBody := recRef.Body.String()
	if strings.Contains(refBody, secretToken) || strings.Contains(refBody, secretURL) || strings.Contains(refBody, "subscriptionUrl") {
		t.Fatalf("POST /api/subscription/refresh leaked subscription URL: %s", refBody)
	}
	var refResp struct {
		Count           int      `json:"count"`
		HasSubscription bool     `json:"has_subscription"`
		Favorites       []string `json:"favorites"`
	}
	if err := json.Unmarshal(recRef.Body.Bytes(), &refResp); err != nil {
		t.Fatalf("unmarshal refresh response: %v", err)
	}
	if refResp.Count != 2 || !refResp.HasSubscription {
		t.Fatalf("unexpected refresh response: %+v", refResp)
	}
	if len(refResp.Favorites) != 1 || refResp.Favorites[0] != subResp.Servers[0].ID {
		t.Fatalf("expected favorite preserved across refresh, got %v", refResp.Favorites)
	}
}
