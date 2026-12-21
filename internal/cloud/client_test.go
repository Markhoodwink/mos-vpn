package cloud

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

func TestDeriveKeysDomainSeparation(t *testing.T) {
	authA, encA, err := DeriveKeys("Mark_One", "SuperSecret123")
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}
	defer ZeroBytes(encA)

	if len(authA) != 64 || len(encA) != 32 {
		t.Fatalf("unexpected key lengths: authHex=%d enc=%d", len(authA), len(encA))
	}
	if authA == hex.EncodeToString(encA) {
		t.Fatal("authKeyHex must differ from encKey (domain separation failed)")
	}

	// Регистр и пробелы не должны менять ключи.
	authA2, encA2, err := DeriveKeys("  mark_one  ", "SuperSecret123")
	if err != nil {
		t.Fatalf("DeriveKeys normalized failed: %v", err)
	}
	defer ZeroBytes(encA2)
	if authA != authA2 || hex.EncodeToString(encA) != hex.EncodeToString(encA2) {
		t.Fatal("expected identical keys for normalized username")
	}

	// Другой логин -> другие ключи.
	authB, encB, err := DeriveKeys("mark_two", "SuperSecret123")
	if err != nil {
		t.Fatalf("DeriveKeys user B failed: %v", err)
	}
	defer ZeroBytes(encB)
	if authA == authB || hex.EncodeToString(encA) == hex.EncodeToString(encB) {
		t.Fatal("different usernames must derive different keys")
	}
}

func TestEncryptDecryptCloudVaultRoundTrip(t *testing.T) {
	_, encKey, err := DeriveKeys("alice", "CorrectHorseBattery")
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}
	defer ZeroBytes(encKey)

	_, wrongKey, err := DeriveKeys("alice", "WrongHorseBattery")
	if err != nil {
		t.Fatalf("DeriveKeys wrong failed: %v", err)
	}
	defer ZeroBytes(wrongKey)

	orig := sub.VaultPayload{
		SubscriptionURL: "https://sub.secret.example/token-xyz",
		Favorites:       []string{"srv-1"},
		Servers: []sub.ServerNode{
			{ID: "srv-1", Name: "Norway", Protocol: "vless", Host: "198.51.100.1", Port: 443},
		},
		ExportedAt: "2026-12-21T12:00:00Z",
	}

	blob, err := EncryptCloudVault(orig, encKey)
	if err != nil {
		t.Fatalf("EncryptCloudVault failed: %v", err)
	}
	blobStr := string(blob)
	if strings.Contains(blobStr, "token-xyz") || strings.Contains(blobStr, "198.51.100.1") || strings.Contains(blobStr, "Norway") {
		t.Fatalf("encrypted vault leaked plaintext data: %s", blobStr)
	}

	decoded, err := DecryptCloudVault(blob, encKey)
	if err != nil {
		t.Fatalf("DecryptCloudVault failed: %v", err)
	}
	if decoded.SubscriptionURL != orig.SubscriptionURL || len(decoded.Servers) != 1 || decoded.Servers[0].ID != "srv-1" || len(decoded.Favorites) != 1 || decoded.Favorites[0] != "srv-1" {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}

	if _, err := DecryptCloudVault(blob, wrongKey); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
}

func TestCloudClientRoundTripZeroKnowledgeAndErrors(t *testing.T) {
	type storedUser struct {
		authKey string
		vault   json.RawMessage
		updated string
	}
	var (
		mu         sync.Mutex
		users      = map[string]*storedUser{}
		seenBodies []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		decErr := json.NewDecoder(r.Body).Decode(&body)
		if decErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, _ := json.Marshal(body)

		mu.Lock()
		defer mu.Unlock()
		seenBodies = append(seenBodies, string(raw))

		var username, authKey string
		_ = json.Unmarshal(body["username"], &username)
		_ = json.Unmarshal(body["auth_key"], &authKey)

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/register":
			if _, exists := users[username]; exists {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"ok":false,"error":"Этот логин уже занят"}`))
				return
			}
			u := &storedUser{
				authKey: authKey,
				vault:   body["encrypted_vault"],
				updated: "2026-12-21T12:00:00Z",
			}
			users[username] = u
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":         true,
				"username":   username,
				"updated_at": u.updated,
			})
		case "/api/auth/login":
			u, exists := users[username]
			if !exists || u.authKey != authKey {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ok":false,"error":"Неверный логин или пароль"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":              true,
				"username":        username,
				"encrypted_vault": u.vault,
				"updated_at":      u.updated,
			})
		case "/api/vault/save":
			u, exists := users[username]
			if !exists || u.authKey != authKey {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ok":false,"error":"Неверный логин или пароль"}`))
				return
			}
			u.vault = body["encrypted_vault"]
			u.updated = "2026-12-21T12:05:00Z"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":         true,
				"updated_at": u.updated,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	const password = "MyVerySecretPassword!"
	const subSecret = "https://panel.example/my-super-secret-sub"
	authKey, encKey, err := DeriveKeys("school_user", password)
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}
	defer ZeroBytes(encKey)

	ctx := context.Background()
	regRes, err := client.Register(ctx, "school_user", authKey, nil, "")
	if err != nil || !regRes.OK {
		t.Fatalf("Register failed: %v resp=%+v", err, regRes)
	}

	// Повторная регистрация -> ошибка 409
	if _, err := client.Register(ctx, "school_user", authKey, nil, ""); err == nil {
		t.Fatal("expected duplicate registration error")
	}

	// Шифруем и сохраняем сейф
	payload := sub.VaultPayload{
		SubscriptionURL: subSecret,
		Favorites:       []string{"fav-1"},
		Servers: []sub.ServerNode{
			{ID: "fav-1", Name: "SecretGermanyNode", Protocol: "vless", Host: "203.0.113.5", Port: 443},
		},
		ExportedAt: "2026-12-21T12:04:00Z",
	}
	encBlob, err := EncryptCloudVault(payload, encKey)
	if err != nil {
		t.Fatalf("EncryptCloudVault failed: %v", err)
	}
	saveRes, err := client.SaveVault(ctx, "school_user", authKey, encBlob)
	if err != nil || !saveRes.OK {
		t.Fatalf("SaveVault failed: %v resp=%+v", err, saveRes)
	}

	// Вход и расшифровка
	loginRes, err := client.Login(ctx, "school_user", authKey)
	if err != nil || !loginRes.OK {
		t.Fatalf("Login failed: %v resp=%+v", err, loginRes)
	}
	restored, err := DecryptCloudVault(loginRes.EncryptedVault, encKey)
	if err != nil {
		t.Fatalf("DecryptCloudVault failed: %v", err)
	}
	if restored.SubscriptionURL != subSecret || len(restored.Servers) != 1 || restored.Servers[0].Name != "SecretGermanyNode" {
		t.Fatalf("unexpected restored payload: %+v", restored)
	}

	// Неверный пароль -> ошибка
	wrongAuth, _, _ := DeriveKeys("school_user", "TotallyWrongPass")
	if _, err := client.Login(ctx, "school_user", wrongAuth); err == nil {
		t.Fatal("expected login error for wrong password")
	}

	// Проверяем, что сервер НИКОГДА не видел пароль, подписку или серверы в открытом виде.
	mu.Lock()
	allBodies := strings.Join(seenBodies, "\n")
	mu.Unlock()
	for _, secret := range []string{password, subSecret, "SecretGermanyNode", "203.0.113.5"} {
		if strings.Contains(allBodies, secret) {
			t.Fatalf("server received plaintext secret %q!", secret)
		}
	}
}

func TestSessionClearZeroesKeys(t *testing.T) {
	sess := NewSession()
	key := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	sess.Set("mark", DefaultCloudURL, "abcdef", key, "2026-12-21T12:00:00Z")

	info := sess.Info("")
	if !info.LoggedIn || info.Username != "mark" {
		t.Fatalf("unexpected session info: %+v", info)
	}
	// Сохраняем ссылку на внутренний срез для проверки зануления.
	internalRef := sess.encKey

	sess.Clear()
	if sess.Info("").LoggedIn {
		t.Fatal("expected logged out after Clear()")
	}
	for i, b := range internalRef {
		if b != 0 {
			t.Fatalf("expected encKey byte %d to be zeroed, got %d", i, b)
		}
	}
}
