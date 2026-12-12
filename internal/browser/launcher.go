package browser

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// TempProfileDir возвращает путь к временному изолированному профилю Chromium.
func TempProfileDir() string {
	return filepath.Join(os.TempDir(), "mos-vpn-browser")
}

// TempFirefoxProfileDir возвращает путь к временному изолированному профилю Firefox.
func TempFirefoxProfileDir() string {
	return filepath.Join(os.TempDir(), "mos-vpn-firefox")
}

// CleanupProfile удаляет временные профили Chromium и Firefox.
func CleanupProfile() error {
	err1 := os.RemoveAll(TempProfileDir())
	err2 := os.RemoveAll(TempFirefoxProfileDir())
	if err1 != nil {
		return err1
	}
	return err2
}

// Cleanup — псевдоним CleanupProfile для очистки всех временных профилей браузера.
func Cleanup() error {
	return CleanupProfile()
}

// DetectBrowsers возвращает список доступных на компьютере браузеров для диагностики.
func DetectBrowsers() []string {
	var found []string
	seen := make(map[string]bool)
	add := func(label string) {
		if label != "" && !seen[label] {
			seen[label] = true
			found = append(found, label)
		}
	}

	if runtime.GOOS == "windows" {
		for _, c := range windowsChromiumCandidates() {
			for _, p := range c.paths {
				if p != "" {
					if _, err := os.Stat(p); err == nil {
						add(c.label)
						break
					}
				}
			}
		}
		for _, name := range []string{"chrome.exe", "msedge.exe", "chromium.exe"} {
			if _, err := exec.LookPath(name); err == nil {
				add(name)
			}
		}
		if _, label := findFirefoxBinary(); label != "" {
			add(label)
		}
		return found
	}

	for _, c := range linuxChromiumCandidates() {
		if _, err := exec.LookPath(c.bin); err == nil {
			add(c.label)
		}
	}
	if _, label := findFirefoxBinary(); label != "" {
		add(label)
	}
	return found
}

// LaunchWithProxy запускает изолированный браузер (Chromium или резервный Firefox) через локальный SOCKS5-прокси.
func LaunchWithProxy(socksProxyAddr string) (string, error) {
	if binPath, label := findBrowserBinary(); binPath != "" {
		profileDir := TempProfileDir()
		if err := os.MkdirAll(profileDir, 0o700); err != nil {
			return "", fmt.Errorf("не удалось создать временный профиль браузера: %w", err)
		}

		proxyArg := fmt.Sprintf("--proxy-server=socks5://%s", strings.TrimSpace(socksProxyAddr))
		args := []string{
			proxyArg,
			"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
			"--proxy-bypass-list=localhost;127.0.0.1;*.local",
			"--disable-quic",
			"--user-data-dir=" + profileDir,
			"--no-first-run",
			"--no-default-browser-check",
		}

		cmd := exec.Command(binPath, args...)
		if err := cmd.Start(); err != nil {
			return "", fmt.Errorf("не удалось запустить %s: %w", label, err)
		}
		return label, nil
	}

	ffPath, ffLabel := findFirefoxBinary()
	if ffPath != "" {
		profileDir := TempFirefoxProfileDir()
		if err := os.MkdirAll(profileDir, 0o700); err != nil {
			return "", fmt.Errorf("не удалось создать временный профиль Firefox: %w", err)
		}
		if err := WriteFirefoxUserJS(profileDir, socksProxyAddr); err != nil {
			return "", fmt.Errorf("не удалось настроить профиль Firefox: %w", err)
		}

		cmd := exec.Command(ffPath, "-no-remote", "-profile", profileDir)
		if err := cmd.Start(); err != nil {
			return "", fmt.Errorf("не удалось запустить %s: %w", ffLabel, err)
		}
		return ffLabel, nil
	}

	return "", fmt.Errorf("не найден совместимый браузер (Chrome, Chromium, Яндекс Браузер, Edge или Firefox)")
}

// BuildFirefoxUserJS формирует содержимое user.js для проксирования Firefox через SOCKS5 без утечек DNS и HTTP/3.
func BuildFirefoxUserJS(socksProxyAddr string) string {
	host, port := parseSocksHostPort(socksProxyAddr)
	return fmt.Sprintf(`// Автоматическая конфигурация MOS-VPN для изолированного профиля Firefox
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", %q);
user_pref("network.proxy.socks_port", %d);
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("network.http.http3.enabled", false);
user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");
`, host, port)
}

// WriteFirefoxUserJS записывает конфигурацию user.js во временный профиль Firefox.
func WriteFirefoxUserJS(profileDir, socksProxyAddr string) error {
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		return err
	}
	userJSPath := filepath.Join(profileDir, "user.js")
	return os.WriteFile(userJSPath, []byte(BuildFirefoxUserJS(socksProxyAddr)), 0o600)
}

func parseSocksHostPort(addr string) (string, int) {
	trimmed := strings.TrimSpace(addr)
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		if p, convErr := strconv.Atoi(portStr); convErr == nil && p > 0 && p <= 65535 {
			if host == "" {
				host = "127.0.0.1"
			}
			return host, p
		}
	}
	return "127.0.0.1", 10808
}

// OpenURL открывает адрес панели управления в системном браузере по умолчанию.
func OpenURL(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	return cmd.Start()
}

type browserCandidate struct {
	label string
	paths []string
}

type linuxBrowserCandidate struct {
	bin   string
	label string
}

func windowsChromiumCandidates() []browserCandidate {
	return []browserCandidate{
		{
			label: "Google Chrome",
			paths: []string{
				filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"),
			},
		},
		{
			label: "Microsoft Edge",
			paths: []string{
				filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
			},
		},
		{
			label: "Яндекс Браузер",
			paths: []string{
				filepath.Join(os.Getenv("LOCALAPPDATA"), "Yandex", "YandexBrowser", "Application", "browser.exe"),
				filepath.Join(os.Getenv("ProgramFiles"), "Yandex", "YandexBrowser", "Application", "browser.exe"),
			},
		},
		{
			label: "Chromium",
			paths: []string{
				filepath.Join(os.Getenv("LOCALAPPDATA"), "Chromium", "Application", "chrome.exe"),
			},
		},
	}
}

func linuxChromiumCandidates() []linuxBrowserCandidate {
	return []linuxBrowserCandidate{
		{"chromium", "Chromium"},
		{"chromium-browser", "Chromium"},
		{"chromium-browser-stable", "Chromium"},
		{"google-chrome", "Google Chrome"},
		{"google-chrome-stable", "Google Chrome"},
		{"yandex-browser", "Яндекс Браузер"},
		{"yandex-browser-stable", "Яндекс Браузер"},
		{"microsoft-edge", "Microsoft Edge"},
		{"msedge", "Microsoft Edge"},
	}
}

func findBrowserBinary() (string, string) {
	if runtime.GOOS == "windows" {
		for _, c := range windowsChromiumCandidates() {
			for _, p := range c.paths {
				if p != "" {
					if _, err := os.Stat(p); err == nil {
						return p, c.label
					}
				}
			}
		}
		for _, name := range []string{"chrome.exe", "msedge.exe", "chromium.exe"} {
			if p, err := exec.LookPath(name); err == nil {
				return p, name
			}
		}
		return "", ""
	}

	for _, c := range linuxChromiumCandidates() {
		if p, err := exec.LookPath(c.bin); err == nil {
			return p, c.label
		}
	}
	return "", ""
}

func findFirefoxBinary() (string, string) {
	if runtime.GOOS == "windows" {
		paths := []string{
			filepath.Join(os.Getenv("ProgramFiles"), "Mozilla Firefox", "firefox.exe"),
			filepath.Join(os.Getenv("ProgramFiles(x86)"), "Mozilla Firefox", "firefox.exe"),
			filepath.Join(os.Getenv("LOCALAPPDATA"), "Mozilla Firefox", "firefox.exe"),
		}
		for _, p := range paths {
			if p != "" {
				if _, err := os.Stat(p); err == nil {
					return p, "Mozilla Firefox"
				}
			}
		}
		if p, err := exec.LookPath("firefox.exe"); err == nil {
			return p, "Mozilla Firefox"
		}
		return "", ""
	}

	for _, c := range []linuxBrowserCandidate{
		{"firefox", "Mozilla Firefox"},
		{"firefox-esr", "Mozilla Firefox ESR"},
	} {
		if p, err := exec.LookPath(c.bin); err == nil {
			return p, c.label
		}
	}
	return "", ""
}
