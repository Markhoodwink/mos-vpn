package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

// AppState хранит локальное состояние клиента между запусками.
type AppState struct {
	SubscriptionURL  string           `json:"subscriptionUrl"`
	SubscriptionHost string           `json:"subscriptionHost"`
	Servers          []sub.ServerNode `json:"servers"`
	SelectedServerID string           `json:"selectedServerId"`
	SysProxyEnabled  bool             `json:"sysProxyEnabled"`
	DirectRU         bool             `json:"direct_ru"`
	DebugLogs        bool             `json:"debug_logs"`
	UpstreamProxy    string           `json:"upstream_proxy,omitempty"`
	Favorites        []string         `json:"favorites,omitempty"`
	CloudURL         string           `json:"cloud_url,omitempty"`
}

// Store управляет чтением, записью и полным удалением state.json.
type Store struct {
	mu       sync.Mutex
	dir      string
	filePath string
}

// NewStore создаёт хранилище в пользовательском каталоге конфигурации ОС.
func NewStore() (*Store, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("не удалось определить каталог конфигурации ОС: %w", err)
	}
	dir := filepath.Join(cfgDir, "mos-vpn")
	return NewStoreWithDir(dir), nil
}

// NewStoreWithDir создаёт хранилище в указанном каталоге (удобно для тестов).
func NewStoreWithDir(dir string) *Store {
	return &Store{
		dir:      dir,
		filePath: filepath.Join(dir, "state.json"),
	}
}

// Dir возвращает путь к каталогу состояния.
func (s *Store) Dir() string {
	return s.dir
}

// Load загружает состояние из файла; если файла нет, возвращает пустое состояние.
func (s *Store) Load() (AppState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return AppState{DirectRU: true}, nil
		}
		return AppState{}, fmt.Errorf("не удалось прочитать state.json: %w", err)
	}

	var st AppState
	if err := json.Unmarshal(data, &st); err != nil {
		return AppState{}, fmt.Errorf("не удалось разобрать state.json: %w", err)
	}

	// Обратная совместимость с v0.1.0: если поле direct_ru отсутствует, включаем обход .ru/.рф по умолчанию.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err == nil {
		if _, ok := rawMap["direct_ru"]; !ok {
			st.DirectRU = true
		}
	}
	return st, nil
}

// Save сохраняет состояние на диск с правами 0600.
func (s *Store) Save(st AppState) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("не удалось создать каталог состояния: %w", err)
	}

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("ошибка сериализации состояния: %w", err)
	}

	if err := os.WriteFile(s.filePath, data, 0o600); err != nil {
		return fmt.Errorf("не удалось записать state.json: %w", err)
	}
	_ = os.Chmod(s.filePath, 0o600)
	return nil
}

// WipeAll безвозвратно удаляет файл состояния и каталог конфигурации mos-vpn.
func (s *Store) WipeAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.RemoveAll(s.dir); err != nil {
		return fmt.Errorf("не удалось удалить каталог состояния: %w", err)
	}
	return nil
}
