//go:build linux

package sysproxy

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

type kdeProxySnapshot struct {
	saved      bool
	proxyType  string
	httpProxy  string
	httpsProxy string
	socksProxy string
	noProxyFor string
}

var (
	kdeSnapshotMu sync.Mutex
	kdeSnapshot   kdeProxySnapshot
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

func findKReadConfig() string {
	for _, bin := range []string{"kreadconfig5", "kreadconfig6"} {
		if path, err := exec.LookPath(bin); err == nil {
			return path
		}
	}
	return ""
}

func readKDEProxyKey(kr, key string) string {
	if kr == "" {
		return ""
	}
	out, err := exec.Command(kr, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func captureKDEDefaultSnapshotLocked() {
	if kdeSnapshot.saved {
		return
	}
	kr := findKReadConfig()
	if kr == "" {
		kdeSnapshot = kdeProxySnapshot{saved: true, proxyType: "0"}
		return
	}

	snap := kdeProxySnapshot{
		saved:      true,
		proxyType:  readKDEProxyKey(kr, "ProxyType"),
		httpProxy:  readKDEProxyKey(kr, "httpProxy"),
		httpsProxy: readKDEProxyKey(kr, "httpsProxy"),
		socksProxy: readKDEProxyKey(kr, "socksProxy"),
		noProxyFor: readKDEProxyKey(kr, "NoProxyFor"),
	}
	if snap.proxyType == "" {
		snap.proxyType = "0"
	}
	// Если прошлый запуск завершился аварийно и в системе остался адрес MOS-VPN, не восстанавливаем петлю.
	if snap.proxyType == "1" && (isLocalMOSProxy(snap.httpProxy) || isLocalMOSProxy(snap.httpsProxy) || isLocalMOSProxy(snap.socksProxy)) {
		snap.proxyType = "0"
		snap.httpProxy = ""
		snap.httpsProxy = ""
		snap.socksProxy = ""
	}
	kdeSnapshot = snap
}

// DetectUpstreamProxy определяет внешний HTTP-прокси из настроек KDE или переменных окружения.
func DetectUpstreamProxy() string {
	kdeSnapshotMu.Lock()
	snap := kdeSnapshot
	kdeSnapshotMu.Unlock()

	if snap.saved && snap.proxyType == "1" {
		if norm := normalizeDetectedProxy(snap.httpsProxy); norm != "" {
			return norm
		}
		if norm := normalizeDetectedProxy(snap.httpProxy); norm != "" {
			return norm
		}
	}

	if kr := findKReadConfig(); kr != "" {
		if readKDEProxyKey(kr, "ProxyType") == "1" {
			if norm := normalizeDetectedProxy(readKDEProxyKey(kr, "httpsProxy")); norm != "" {
				return norm
			}
			if norm := normalizeDetectedProxy(readKDEProxyKey(kr, "httpProxy")); norm != "" {
				return norm
			}
		}
	}

	return detectEnvUpstreamProxy()
}

// Enable включает системный ручной прокси в KDE Plasma (kioslaverc) без прав root.
func Enable(cfg Config) error {
	kw := findKWriteConfig()
	if kw == "" {
		return fmt.Errorf("не найдена утилита kwriteconfig5/kwriteconfig6 (KDE Plasma). Используйте кнопку «Открыть браузер через VPN»")
	}

	kdeSnapshotMu.Lock()
	captureKDEDefaultSnapshotLocked()
	kdeSnapshotMu.Unlock()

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

// Disable восстанавливает исходный системный прокси KDE Plasma (или отключает его, если ранее прокси не было).
func Disable() error {
	kw := findKWriteConfig()
	if kw == "" {
		return nil
	}

	kdeSnapshotMu.Lock()
	snap := kdeSnapshot
	kdeSnapshot = kdeProxySnapshot{}
	kdeSnapshotMu.Unlock()

	if snap.saved && snap.proxyType != "" && snap.proxyType != "0" {
		writes := [][2]string{
			{"ProxyType", snap.proxyType},
			{"httpProxy", snap.httpProxy},
			{"httpsProxy", snap.httpsProxy},
			{"socksProxy", snap.socksProxy},
			{"NoProxyFor", snap.noProxyFor},
		}
		for _, kv := range writes {
			cmd := exec.Command(kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", kv[0], kv[1])
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("ошибка восстановления KDE прокси (%s): %v (%s)", kv[0], err, strings.TrimSpace(string(out)))
			}
		}
		reloadKDEProxy()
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
