//go:build windows

package sysproxy

import (
	"fmt"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey         = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetOptionSettingsChanged = 39
	internetOptionRefresh       = 37
)

var (
	wininet               = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

type winProxySnapshot struct {
	saved         bool
	proxyEnable   uint32
	proxyServer   string
	proxyOverride string
	hasOverride   bool
}

var (
	winSnapshotMu sync.Mutex
	winSnapshot   winProxySnapshot
)

// PlatformLabel возвращает название поддерживаемой подсистемы прокси.
func PlatformLabel() string {
	return "Windows (WinINET)"
}

// IsSupported сообщает, доступна ли настройка системного прокси на Windows.
func IsSupported() bool {
	return true
}

func readWinINETState() (enable uint32, server string, override string, hasOverride bool) {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return 0, "", "", false
	}
	defer key.Close()

	if val, _, err := key.GetIntegerValue("ProxyEnable"); err == nil {
		enable = uint32(val)
	}
	if val, _, err := key.GetStringValue("ProxyServer"); err == nil {
		server = strings.TrimSpace(val)
	}
	if val, _, err := key.GetStringValue("ProxyOverride"); err == nil {
		override = val
		hasOverride = true
	}
	return enable, server, override, hasOverride
}

func captureWinProxySnapshotLocked() {
	if winSnapshot.saved {
		return
	}
	enable, server, override, hasOverride := readWinINETState()
	if enable == 1 && isLocalMOSProxy(server) {
		enable = 0
		server = ""
	}
	winSnapshot = winProxySnapshot{
		saved:         true,
		proxyEnable:   enable,
		proxyServer:   server,
		proxyOverride: override,
		hasOverride:   hasOverride,
	}
}

// DetectUpstreamProxy определяет внешний HTTP-прокси из настроек Windows (WinINET) или переменных окружения.
func DetectUpstreamProxy() string {
	winSnapshotMu.Lock()
	snap := winSnapshot
	winSnapshotMu.Unlock()

	if snap.saved && snap.proxyEnable == 1 {
		if norm := normalizeDetectedProxy(snap.proxyServer); norm != "" {
			return norm
		}
	}

	enable, server, _, _ := readWinINETState()
	if enable == 1 {
		if norm := normalizeDetectedProxy(server); norm != "" {
			return norm
		}
	}

	return detectEnvUpstreamProxy()
}

// Enable включает системный прокси WinINET для текущего пользователя, сохраняя исходные настройки ОС.
func Enable(cfg Config) error {
	winSnapshotMu.Lock()
	captureWinProxySnapshotLocked()
	winSnapshotMu.Unlock()

	key, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("не удалось открыть настройки прокси Windows в реестре: %w", err)
	}
	defer key.Close()

	httpAddr := strings.TrimSpace(cfg.HTTPAddr)
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("не удалось включить ProxyEnable: %w", err)
	}
	if err := key.SetStringValue("ProxyServer", httpAddr); err != nil {
		return fmt.Errorf("не удалось записать ProxyServer: %w", err)
	}
	if err := key.SetStringValue("ProxyOverride", "localhost;127.0.0.1;<local>"); err != nil {
		return fmt.Errorf("не удалось записать ProxyOverride: %w", err)
	}

	notifyWinINET()
	return nil
}

// Disable восстанавливает исходный прокси Windows (WinINET) или отключает его, если ранее прокси не использовался.
func Disable() error {
	winSnapshotMu.Lock()
	snap := winSnapshot
	winSnapshot = winProxySnapshot{}
	winSnapshotMu.Unlock()

	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer key.Close()

	if snap.saved && snap.proxyEnable == 1 && snap.proxyServer != "" && !isLocalMOSProxy(snap.proxyServer) {
		if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
			return fmt.Errorf("не удалось восстановить ProxyEnable: %w", err)
		}
		if err := key.SetStringValue("ProxyServer", snap.proxyServer); err != nil {
			return fmt.Errorf("не удалось восстановить ProxyServer: %w", err)
		}
		if snap.hasOverride {
			_ = key.SetStringValue("ProxyOverride", snap.proxyOverride)
		}
		notifyWinINET()
		return nil
	}

	if err := key.SetDWordValue("ProxyEnable", 0); err != nil {
		return fmt.Errorf("не удалось отключить ProxyEnable: %w", err)
	}
	notifyWinINET()
	return nil
}

func notifyWinINET() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
