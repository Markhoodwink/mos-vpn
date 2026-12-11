//go:build windows

package sysproxy

import (
	"fmt"
	"strings"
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

// PlatformLabel возвращает название поддерживаемой подсистемы прокси.
func PlatformLabel() string {
	return "Windows (WinINET)"
}

// IsSupported сообщает, доступна ли настройка системного прокси на Windows.
func IsSupported() bool {
	return true
}

// Enable включает системный прокси WinINET для текущего пользователя.
func Enable(cfg Config) error {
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

// Disable отключает системный прокси WinINET для текущего пользователя.
func Disable() error {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer key.Close()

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
