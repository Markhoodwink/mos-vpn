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
	return NewServer("0.3.1", mgr, store, nil)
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
	if health["ok"] != true || health["version"] != "0.3.1" {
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
	for _, want := range []string{"MOS-VPN", "v0.3.1", "toggleSubBlurBtn", "Показать"} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("expected %q in index.html", want)
		}
	}
	for _, forbidden := range []string{"fonts.googleapis.com", "fonts.gstatic.com", "cdn.jsdelivr.net", "unpkg.com"} {
		if strings.Contains(strings.ToLower(htmlBody), forbidden) {
			t.Fatalf("index.html must be 100%% offline, found forbidden external link %q", forbidden)
		}
	}

	// Проверка CSS
	recCSS := httptest.NewRecorder()
	reqCSS := httptest.NewRequest(http.MethodGet, "/style.css", nil)
	srv.Handler().ServeHTTP(recCSS, reqCSS)
	if recCSS.Code != http.StatusOK {
		t.Fatalf("expected 200 on /style.css, got %d", recCSS.Code)
	}
	cssBody := strings.ToLower(recCSS.Body.String())
	if strings.Contains(cssBody, "fonts.googleapis.com") || strings.Contains(cssBody, "http://") || strings.Contains(cssBody, "https://") {
		t.Fatalf("style.css must not reference external URLs or Google Fonts")
	}

	// Проверка JS
	recJS := httptest.NewRecorder()
	reqJS := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	srv.Handler().ServeHTTP(recJS, reqJS)
	if recJS.Code != http.StatusOK {
		t.Fatalf("expected 200 on /app.js, got %d", recJS.Code)
	}
}
