package cloud

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

const (
	// CloudVaultFormatV1 — идентификатор формата E2E-сейфа в облачном хранилище.
	CloudVaultFormatV1 = "mos-vpn-cloud-v1"
	// MinPasswordRunes — минимальная длина пароля облачного аккаунта.
	MinPasswordRunes = 6

	pbkdf2Iterations = 100000
	keyLen           = 32
	nonceLen         = 12
)

var usernameRE = regexp.MustCompile(`^[a-z0-9_-]{3,32}$`)

// CloudVaultEnvelope — внешний JSON-конверт зашифрованного облачного сейфа.
type CloudVaultEnvelope struct {
	Format     string `json:"format"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// NormalizeUsername приводит логин к нижнему регистру и проверяет допустимый формат.
func NormalizeUsername(raw string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if !usernameRE.MatchString(u) {
		return "", fmt.Errorf("логин должен содержать 3–32 символа: латинские буквы (a-z), цифры, _ или -")
	}
	return u, nil
}

// DeriveKeys выводит два независимых ключа из логина и пароля через PBKDF2-SHA256 (100 000 итераций):
//   - authKeyHex (соль "mos-vpn-auth-v1:<username>") отправляется на сервер для проверки входа;
//   - encKey (соль "mos-vpn-e2ee-v1:<username>") остаётся только в RAM клиента для AES-256-GCM.
func DeriveKeys(username, password string) (authKeyHex string, encKey []byte, err error) {
	normUser, err := NormalizeUsername(username)
	if err != nil {
		return "", nil, err
	}
	if len(password) == 0 {
		return "", nil, fmt.Errorf("введите пароль облачного аккаунта")
	}

	authSalt := []byte("mos-vpn-auth-v1:" + normUser)
	authRaw, err := pbkdf2.Key(sha256.New, password, authSalt, pbkdf2Iterations, keyLen)
	if err != nil {
		return "", nil, fmt.Errorf("ошибка формирования ключа авторизации: %w", err)
	}
	authKeyHex = hex.EncodeToString(authRaw)
	ZeroBytes(authRaw)

	encSalt := []byte("mos-vpn-e2ee-v1:" + normUser)
	encKey, err = pbkdf2.Key(sha256.New, password, encSalt, pbkdf2Iterations, keyLen)
	if err != nil {
		return "", nil, fmt.Errorf("ошибка формирования ключа шифрования: %w", err)
	}

	return authKeyHex, encKey, nil
}

// EncryptCloudVault шифрует payload с помощью AES-256-GCM и случайного 12-байтного nonce.
func EncryptCloudVault(payload sub.VaultPayload, encKey []byte) ([]byte, error) {
	if len(encKey) != keyLen {
		return nil, fmt.Errorf("некорректная длина ключа шифрования")
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("ошибка подготовки облачного сейфа: %w", err)
	}

	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("ошибка генерации одноразового вектора: %w", err)
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fmt.Errorf("ошибка инициализации AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("ошибка инициализации AES-GCM: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plain, []byte(CloudVaultFormatV1))
	env := CloudVaultEnvelope{
		Format:     CloudVaultFormatV1,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	out, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("ошибка упаковки облачного сейфа: %w", err)
	}
	return out, nil
}

// DecryptCloudVault проверяет формат и расшифровывает облачный сейф с помощью ключа encKey.
func DecryptCloudVault(blob []byte, encKey []byte) (sub.VaultPayload, error) {
	if len(encKey) != keyLen {
		return sub.VaultPayload{}, fmt.Errorf("некорректная длина ключа расшифровки")
	}

	var env CloudVaultEnvelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return sub.VaultPayload{}, fmt.Errorf("повреждённый формат облачного сейфа")
	}
	if env.Format != CloudVaultFormatV1 {
		return sub.VaultPayload{}, fmt.Errorf("неподдерживаемый формат облачного сейфа")
	}

	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != nonceLen {
		return sub.VaultPayload{}, fmt.Errorf("повреждённый вектор шифрования облачного сейфа")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return sub.VaultPayload{}, fmt.Errorf("повреждённые данные облачного сейфа")
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return sub.VaultPayload{}, fmt.Errorf("ошибка инициализации AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return sub.VaultPayload{}, fmt.Errorf("ошибка инициализации AES-GCM: %w", err)
	}

	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(CloudVaultFormatV1))
	if err != nil {
		return sub.VaultPayload{}, fmt.Errorf("не удалось расшифровать облачный сейф: неверный пароль или повреждённые данные")
	}

	var payload sub.VaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return sub.VaultPayload{}, fmt.Errorf("повреждённое содержимое облачного сейфа")
	}
	return payload, nil
}

// ZeroBytes перезаписывает байтовый срез нулями (очистка ключей в RAM).
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
