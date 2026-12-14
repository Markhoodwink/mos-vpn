package sub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestVaultRoundTrip(t *testing.T) {
	servers := []ServerNode{
		{
			ID:       "srv-1",
			Name:     "Финляндия Reality",
			Protocol: "vless",
			Host:     "198.51.100.10",
			Port:     443,
			UUID:     "11111111-2222-3333-4444-555555555555",
			Network:  "tcp",
			Security: "reality",
			SNI:      "www.microsoft.com",
		},
		{
			ID:       "srv-2",
			Name:     "Германия gRPC",
			Protocol: "trojan",
			Host:     "198.51.100.20",
			Port:     443,
			Password: "secret-password",
			Network:  "grpc",
			Security: "tls",
		},
	}
	subURL := "https://sub.example.org/secret-token-12345"

	raw, err := ExportVault(servers, subURL, "2026")
	if err != nil {
		t.Fatalf("ExportVault error: %v", err)
	}

	var env VaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.Format != VaultFormatV1 {
		t.Fatalf("expected format %q, got %q", VaultFormatV1, env.Format)
	}
	if env.Salt == "" || env.Nonce == "" || env.Ciphertext == "" {
		t.Fatalf("expected non-empty encrypted envelope fields: %+v", env)
	}
	if strings.Contains(string(raw), "secret-token-12345") || strings.Contains(string(raw), "198.51.100.10") {
		t.Fatalf("exported vault must not contain plaintext secrets")
	}

	got, err := ImportVault(raw, "2026")
	if err != nil {
		t.Fatalf("ImportVault error: %v", err)
	}
	if got.SubscriptionURL != subURL {
		t.Fatalf("expected subscriptionUrl %q, got %q", subURL, got.SubscriptionURL)
	}
	if len(got.Servers) != len(servers) {
		t.Fatalf("expected %d servers, got %d", len(servers), len(got.Servers))
	}
	if got.Servers[0].ID != "srv-1" || got.Servers[1].Password != "secret-password" {
		t.Fatalf("unexpected imported servers: %+v", got.Servers)
	}
}

func TestVaultWrongPIN(t *testing.T) {
	servers := []ServerNode{
		{ID: "srv-1", Name: "Test", Protocol: "vless", Host: "198.51.100.10", Port: 443},
	}
	raw, err := ExportVault(servers, "", "9876")
	if err != nil {
		t.Fatalf("ExportVault error: %v", err)
	}

	_, err = ImportVault(raw, "0000")
	if err == nil {
		t.Fatalf("expected error on wrong PIN")
	}
	if !strings.Contains(err.Error(), "PIN-код") {
		t.Fatalf("expected Russian PIN error, got: %v", err)
	}
}

func TestVaultCorruptedAndValidation(t *testing.T) {
	if _, err := ExportVault(nil, "", "1234"); err == nil {
		t.Fatalf("expected error on empty servers")
	}
	if _, err := ExportVault([]ServerNode{{ID: "1"}}, "", "123"); err == nil {
		t.Fatalf("expected error on short PIN")
	}
	if _, err := ImportVault([]byte("{bad json"), "1234"); err == nil {
		t.Fatalf("expected error on corrupted JSON")
	}
	if _, err := ImportVault([]byte(`{"format":"other-v0","salt":"AAAA","nonce":"BBBB","ciphertext":"CCCC"}`), "1234"); err == nil {
		t.Fatalf("expected error on unsupported format")
	}

	valid, err := ExportVault([]ServerNode{{ID: "1", Name: "N1"}}, "", "4321")
	if err != nil {
		t.Fatalf("ExportVault error: %v", err)
	}
	var env VaultEnvelope
	_ = json.Unmarshal(valid, &env)
	env.Ciphertext = "not-valid-base64!!!"
	corrupted, _ := json.Marshal(env)
	if _, err := ImportVault(corrupted, "4321"); err == nil {
		t.Fatalf("expected error on corrupted ciphertext")
	}
}

func TestVaultFavoritesRoundTripAndLegacyCompat(t *testing.T) {
	servers := []ServerNode{
		{ID: "srv-no", Name: "🇳🇴 0.5X - Норвегия", Protocol: "vless", Host: "198.51.100.10", Port: 2053, Network: "grpc", Security: "tls"},
		{ID: "srv-de", Name: "🇩🇪 Germany Reality", Protocol: "vless", Host: "198.51.100.20", Port: 443, Network: "tcp", Security: "reality"},
	}

	raw, err := ExportVault(servers, "https://sub.example.org/test", "4242", "srv-no", "srv-no", " ")
	if err != nil {
		t.Fatalf("ExportVault with favorites error: %v", err)
	}
	got, err := ImportVault(raw, "4242")
	if err != nil {
		t.Fatalf("ImportVault with favorites error: %v", err)
	}
	if len(got.Favorites) != 1 || got.Favorites[0] != "srv-no" {
		t.Fatalf("expected deduplicated favorites [srv-no], got %v", got.Favorites)
	}

	// Обратная совместимость с v0.4.0: расшифровываем полезную нагрузку без поля favorites.
	legacyPlain := []byte(`{"servers":[{"id":"srv-de","name":"Legacy DE","protocol":"vless","host":"198.51.100.20","port":443}],"subscriptionUrl":"https://legacy.example/sub","exportedAt":"2026-01-01T00:00:00Z"}`)
	salt := []byte("0123456789abcdef")
	nonce := []byte("123456789012")
	key, err := pbkdf2.Key(sha256.New, "1357", salt, vaultPBKDF2Iter, vaultKeyLen)
	if err != nil {
		t.Fatalf("pbkdf2: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	ct := gcm.Seal(nil, nonce, legacyPlain, []byte(VaultFormatV1))
	legacyEnv, err := json.Marshal(VaultEnvelope{
		Format:     VaultFormatV1,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	})
	if err != nil {
		t.Fatalf("marshal legacy envelope: %v", err)
	}

	legacyGot, err := ImportVault(legacyEnv, "1357")
	if err != nil {
		t.Fatalf("expected v0.4.0 vault without favorites to import cleanly, got: %v", err)
	}
	if len(legacyGot.Servers) != 1 || legacyGot.Servers[0].ID != "srv-de" {
		t.Fatalf("unexpected legacy imported servers: %+v", legacyGot.Servers)
	}
	if len(legacyGot.Favorites) != 0 {
		t.Fatalf("expected empty favorites on legacy v0.4.0 import, got %v", legacyGot.Favorites)
	}
}
