package engine

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
	xlog "github.com/xtls/xray-core/common/log"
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

	logsMu    sync.Mutex
	debugLogs bool
	logs      []LogEntry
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
	m.logsMu.Lock()
	defer m.logsMu.Unlock()

	m.addLogLocked(level, msg)
}

func (m *Manager) setDebugLogs(enabled bool) {
	m.logsMu.Lock()
	m.debugLogs = enabled
	m.logsMu.Unlock()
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
	m.logsMu.Lock()
	defer m.logsMu.Unlock()

	out := make([]LogEntry, len(m.logs))
	copy(out, m.logs)
	return out
}

// Start собирает конфигурацию и запускает встроенный Xray-core.
func (m *Manager) Start(node sub.ServerNode, subHost string) error {
	return m.StartWithOptions(node, subHost, sub.BuildOptions{})
}

// StartWithOptions собирает конфигурацию с заданными параметрами и запускает встроенный Xray-core.
func (m *Manager) StartWithOptions(node sub.ServerNode, subHost string, opts sub.BuildOptions) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance != nil {
		_ = m.instance.Close()
		m.instance = nil
		m.activeServer = nil
		m.AddLog("info", "Предыдущее подключение остановлено перед переключением")
	}

	m.setDebugLogs(opts.DebugLogs)

	cfgBytes, err := sub.BuildXrayConfigWithOptions(node, subHost, opts)
	if err != nil {
		m.lastError = fmt.Sprintf("Ошибка сборки конфигурации Xray: %v", err)
		m.AddLog("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	cfg, err := core.LoadConfig("json", bytes.NewReader(cfgBytes))
	if err != nil {
		m.lastError = fmt.Sprintf("Ошибка разбора конфигурации ядром Xray: %v", err)
		m.AddLog("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	inst, err := core.New(cfg)
	if err != nil {
		m.lastError = fmt.Sprintf("Не удалось создать экземпляр Xray: %v", err)
		m.AddLog("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		m.lastError = fmt.Sprintf("Не удалось запустить Xray (возможно, порт 10808/10809 уже занят): %v", err)
		m.AddLog("error", m.lastError)
		return fmt.Errorf("%s", m.lastError)
	}

	xlog.RegisterHandler(&managerLogHandler{mgr: m})

	nodeCopy := node
	m.instance = inst
	m.activeServer = &nodeCopy
	m.startedAt = time.Now()
	m.lastError = ""
	m.AddLog("info", fmt.Sprintf("Подключено к узлу «%s» (%s:%d, %s/%s)", node.Name, node.Host, node.Port, node.Protocol, node.Security))
	return nil
}

type managerLogHandler struct {
	mgr *Manager
}

func (h *managerLogHandler) Handle(msg xlog.Message) {
	if msg == nil || h.mgr == nil {
		return
	}
	text := strings.TrimSpace(msg.String())
	if text == "" {
		return
	}

	level := "info"
	if gm, ok := msg.(*xlog.GeneralMessage); ok {
		switch gm.Severity {
		case xlog.Severity_Error:
			level = "error"
		case xlog.Severity_Warning:
			level = "warn"
		case xlog.Severity_Info:
			level = "info"
		case xlog.Severity_Debug:
			level = "debug"
		}
	}

	h.mgr.logsMu.Lock()
	debugEnabled := h.mgr.debugLogs
	if level == "debug" && !debugEnabled {
		h.mgr.logsMu.Unlock()
		return
	}
	if level == "info" && !debugEnabled && !isImportantXrayMessage(text) {
		h.mgr.logsMu.Unlock()
		return
	}
	if isImportantXrayMessage(text) && level == "info" {
		level = "warn"
	}
	h.mgr.addLogLocked(level, "[Xray] "+text)
	h.mgr.logsMu.Unlock()
}

func isImportantXrayMessage(text string) bool {
	lower := strings.ToLower(text)
	for _, kw := range []string{"failed", "error", "tls:", "x509:", "rejected", "unavailable", "closed", "timeout", "eof"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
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
		m.AddLog("error", m.lastError)
		return err
	}
	m.AddLog("info", fmt.Sprintf("Отключено от узла «%s»", name))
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
