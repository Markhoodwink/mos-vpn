package sub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// VaultFormatV1 — идентификатор формата зашифрованного офлайн-сейфа .mosvpn.
	VaultFormatV1    = "mos-vpn-vault-v1"
	vaultSaltLen     = 16
	vaultNonceLen    = 12
	vaultKeyLen      = 32
	vaultPBKDF2Iter  = 100000
	vaultMinPINRunes = 4
)

// VaultPayload хранит расшифрованные серверы, избранные узлы и ссылку подписки.
type VaultPayload struct {
	Servers         []ServerNode `json:"servers"`
	SubscriptionURL string       `json:"subscriptionUrl,omitempty"`
	Favorites       []string     `json:"favorites,omitempty"`
	ExportedAt      string       `json:"exportedAt"`
}

// VaultEnvelope представляет внешний JSON-контейнер файла .mosvpn.
type VaultEnvelope struct {
	Format     string `json:"format"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// ExportVault шифрует список серверов, ссылку подписки и (опционально) список избранных ID под PIN-кодом в JSON-контейнер .mosvpn.
func ExportVault(servers []ServerNode, subURL string, pin string, favorites ...string) ([]byte, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("нет серверов для сохранения в офлайн-сейф")
	}
	cleanPIN := strings.TrimSpace(pin)
	if len([]rune(cleanPIN)) < vaultMinPINRunes {
		return nil, fmt.Errorf("PIN-код должен содержать минимум 4 символа")
	}

	var cleanFavs []string
	if len(favorites) > 0 {
		seen := make(map[string]bool, len(favorites))
		cleanFavs = make([]string, 0, len(favorites))
		for _, id := range favorites {
			id = strings.TrimSpace(id)
			if id != "" && !seen[id] {
				seen[id] = true
				cleanFavs = append(cleanFavs, id)
			}
		}
		if len(cleanFavs) == 0 {
			cleanFavs = nil
		}
	}

	payload := VaultPayload{
		Servers:         servers,
		SubscriptionURL: strings.TrimSpace(subURL),
		Favorites:       cleanFavs,
		ExportedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("ошибка подготовки данных сейфа: %w", err)
	}

	salt := make([]byte, vaultSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("ошибка генерации соли шифрования: %w", err)
	}
	nonce := make([]byte, vaultNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("ошибка генерации одноразового вектора: %w", err)
	}

	key, err := pbkdf2.Key(sha256.New, cleanPIN, salt, vaultPBKDF2Iter, vaultKeyLen)
	if err != nil {
		return nil, fmt.Errorf("ошибка формирования ключа шифрования: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("ошибка инициализации AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("ошибка инициализации AES-GCM: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plain, []byte(VaultFormatV1))
	env := VaultEnvelope{
		Format:     VaultFormatV1,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("ошибка сохранения файла сейфа: %w", err)
	}
	return out, nil
}

// ImportVault расшифровывает файл .mosvpn с помощью PIN-кода и возвращает серверы и подписку.
func ImportVault(data []byte, pin string) (VaultPayload, error) {
	cleanPIN := strings.TrimSpace(pin)
	if len([]rune(cleanPIN)) < vaultMinPINRunes {
		return VaultPayload{}, fmt.Errorf("PIN-код должен содержать минимум 4 символа")
	}

	var env VaultEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return VaultPayload{}, fmt.Errorf("повреждённый или неподдерживаемый файл сейфа (.mosvpn)")
	}
	if env.Format != VaultFormatV1 {
		return VaultPayload{}, fmt.Errorf("повреждённый или неподдерживаемый файл сейфа (.mosvpn)")
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != vaultSaltLen {
		return VaultPayload{}, fmt.Errorf("повреждённый или неподдерживаемый файл сейфа (.mosvpn)")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != vaultNonceLen {
		return VaultPayload{}, fmt.Errorf("повреждённый или неподдерживаемый файл сейфа (.mosvpn)")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return VaultPayload{}, fmt.Errorf("повреждённый или неподдерживаемый файл сейфа (.mosvpn)")
	}

	key, err := pbkdf2.Key(sha256.New, cleanPIN, salt, vaultPBKDF2Iter, vaultKeyLen)
	if err != nil {
		return VaultPayload{}, fmt.Errorf("ошибка формирования ключа расшифровки: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return VaultPayload{}, fmt.Errorf("ошибка инициализации AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return VaultPayload{}, fmt.Errorf("ошибка инициализации AES-GCM: %w", err)
	}

	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(VaultFormatV1))
	if err != nil {
		return VaultPayload{}, fmt.Errorf("неверный PIN-код или повреждённый файл сейфа (.mosvpn)")
	}

	var payload VaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return VaultPayload{}, fmt.Errorf("повреждённое содержимое файла сейфа (.mosvpn)")
	}
	if len(payload.Servers) == 0 {
		return VaultPayload{}, fmt.Errorf("файл сейфа не содержит серверов")
	}

	return payload, nil
}
