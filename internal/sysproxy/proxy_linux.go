//go:build linux

package sysproxy

import (
	"fmt"
	"os/exec"
	"strings"
)

// PlatformLabel возвращает название поддерживаемой подсистемы прокси.
func PlatformLabel() string {
	return "М ОС / KDE Plasma"
}

// IsSupported проверяет наличие утилиты настройки KDE без root-прав.
func IsSupported() bool {
	return findKWriteConfig() != ""
}

func findKWriteConfig() string {
	for _, bin := range []string{"kwriteconfig5", "kwriteconfig6"} {
		if path, err := exec.LookPath(bin); err == nil {
			return path
		}
	}
	return ""
}

// Enable включает системный ручной прокси в KDE Plasma (kioslaverc) без прав root.
func Enable(cfg Config) error {
	kw := findKWriteConfig()
	if kw == "" {
		return fmt.Errorf("не найдена утилита kwriteconfig5/kwriteconfig6 (KDE Plasma). Используйте кнопку «Открыть браузер через VPN»")
	}

	httpURL := "http://" + strings.TrimSpace(cfg.HTTPAddr)
	socksURL := "socks://" + strings.TrimSpace(cfg.SOCKSAddr)

	writes := [][2]string{
		{"ProxyType", "1"},
		{"httpProxy", httpURL},
		{"httpsProxy", httpURL},
		{"socksProxy", socksURL},
		{"NoProxyFor", "localhost,127.0.0.1,::1"},
	}

	for _, kv := range writes {
		cmd := exec.Command(kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", kv[0], kv[1])
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("ошибка настройки KDE прокси (%s): %v (%s)", kv[0], err, strings.TrimSpace(string(out)))
		}
	}

	reloadKDEProxy()
	return nil
}

// Disable отключает системный прокси в KDE Plasma (ProxyType=0).
func Disable() error {
	kw := findKWriteConfig()
	if kw == "" {
		return nil
	}

	cmd := exec.Command(kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ошибка сброса KDE прокси: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	reloadKDEProxy()
	return nil
}

func reloadKDEProxy() {
	if path, err := exec.LookPath("dbus-send"); err == nil {
		_ = exec.Command(
			path,
			"--type=signal",
			"/KIO/Scheduler",
			"org.kde.KIO.Scheduler.reparseSlaveConfiguration",
			"string:",
		).Run()
		return
	}
	for _, qb := range []string{"qdbus", "qdbus-qt5", "qdbus6"} {
		if path, err := exec.LookPath(qb); err == nil {
			_ = exec.Command(path, "org.kde.klauncher5", "/KIO/Scheduler", "reparseSlaveConfiguration", "").Run()
			return
		}
	}
}
