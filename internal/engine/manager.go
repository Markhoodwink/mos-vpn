package engine

import (
	"bytes"
	"fmt"
	"sync"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
	core "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

const maxLogEntries = 200

// LogEntry представляет одну запись журнала работы клиента.
type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// StatusSnapshot описывает текущее состояние VPN-движка.
type StatusSnapshot struct {
	Connected    bool            `json:"connected"`
	ActiveServer *sub.ServerNode `json:"activeServer,omitempty"`
	StartedAt    string          `json:"startedAt,omitempty"`
	HTTPProxy    string          `json:"httpProxy"`
	SOCKSProxy   string          `json:"socksProxy"`
	LastError    string          `json:"lastError,omitempty"`
}

// Manager управляет жизненным циклом встроенного экземпляра Xray-core.
type Manager struct {
	mu           sync.Mutex
	instance     *core.Instance
	activeServer *sub.ServerNode
	startedAt    time.Time
	lastError    string
	logs         []LogEntry
}

// NewManager создаёт новый менеджер Xray-движка.
func NewManager() *Manager {
	m := &Manager{
		logs: make([]LogEntry, 0, maxLogEntries),
	}
	m.AddLog("info", "Ядро Xray инициализировано и готово к работе")
	return m
}

// AddLog добавляет запись в кольцевой буфер журнала (до 200 последних строк).
func (m *Manager) AddLog(level, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.addLogLocked(level, msg)
}

func (m *Manager) addLogLocked(level, msg string) {
	entry := LogEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
	}
	if len(m.logs) >= maxLogEntries {
		copy(m.logs, m.logs[1:])
		m.logs[len(m.logs)-1] = entry
		return
	}
	m.logs = append(m.logs, entry)
}

// Logs возвращает копию текущих записей журнала.
func (m *Manager) Logs() []LogEntry {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]LogEntry, len(m.logs))
	copy(out, m.logs)
	return out
}

// Start собирает конфигурацию и запускает встроенный Xray-core.
func (m *Manager) Start(node sub.ServerNode, subHost string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance != nil {
		_ = m.instance.Close()
		m.instance = nil
		m.activeServer = nil
		m.addLogLocked("info", "Предыдущее подключение остановлено перед переключением")
	}

	cfgBytes, err := sub.BuildXrayConfig(node, subHost)
	if err != nil {
		m.lastError = fmt.Sprintf("Ошибка сборки конфигурации Xray: %v", err)
		m.addLogLocked("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	cfg, err := core.LoadConfig("json", bytes.NewReader(cfgBytes))
	if err != nil {
		m.lastError = fmt.Sprintf("Ошибка разбора конфигурации ядром Xray: %v", err)
		m.addLogLocked("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	inst, err := core.New(cfg)
	if err != nil {
		m.lastError = fmt.Sprintf("Не удалось создать экземпляр Xray: %v", err)
		m.addLogLocked("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		m.lastError = fmt.Sprintf("Не удалось запустить Xray (возможно, порт 10808/10809 уже занят): %v", err)
		m.addLogLocked("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	nodeCopy := node
	m.instance = inst
	m.activeServer = &nodeCopy
	m.startedAt = time.Now()
	m.lastError = ""
	m.addLogLocked("info", fmt.Sprintf("Подключено к узлу «%s» (%s:%d, %s/%s)", node.Name, node.Host, node.Port, node.Protocol, node.Security))
	return nil
}

// Stop останавливает активный экземпляр Xray-core.
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance == nil {
		return nil
	}
	err := m.instance.Close()
	m.instance = nil
	name := ""
	if m.activeServer != nil {
		name = m.activeServer.Name
	}
	m.activeServer = nil
	m.startedAt = time.Time{}

	if err != nil {
		m.lastError = fmt.Sprintf("Ошибка остановки ядра Xray: %v", err)
		m.addLogLocked("error", m.lastError)
		return err
	}
	m.addLogLocked("info", fmt.Sprintf("Отключено от узла «%s»", name))
	return nil
}

// Status возвращает потокобезопасный снимок состояния подключения.
func (m *Manager) Status() StatusSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	snap := StatusSnapshot{
		Connected:  m.instance != nil,
		HTTPProxy:  fmt.Sprintf("%s:%d", sub.HTTPProxyAddr, sub.HTTPProxyPort),
		SOCKSProxy: fmt.Sprintf("%s:%d", sub.SOCKSProxyAddr, sub.SOCKSProxyPort),
		LastError:  m.lastError,
	}
	if m.activeServer != nil {
		cp := *m.activeServer
		snap.ActiveServer = &cp
	}
	if !m.startedAt.IsZero() {
		snap.StartedAt = m.startedAt.Format(time.RFC3339)
	}
	return snap
}
