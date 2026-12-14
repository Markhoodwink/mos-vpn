package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Markhoodwink/mos-vpn/internal/engine"
	"github.com/Markhoodwink/mos-vpn/internal/state"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	store := state.NewStoreWithDir(t.TempDir())
	mgr := engine.NewManager()
	return NewServer("0.4.1", mgr, store, nil)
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
	if health["ok"] != true || health["version"] != "0.4.1" {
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
		"v0.4.1",
		"toggleSubBlurBtn",
		"Показать",
		"exportVaultBtn",
		"importVaultBtn",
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

	// Проверка JS
	recJS := httptest.NewRecorder()
	reqJS := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	srv.Handler().ServeHTTP(recJS, reqJS)
	if recJS.Code != http.StatusOK {
		t.Fatalf("expected 200 on /app.js, got %d", recJS.Code)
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
