package browser

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// TempProfileDir возвращает путь к временному изолированному профилю браузера.
func TempProfileDir() string {
	return filepath.Join(os.TempDir(), "mos-vpn-browser")
}

// CleanupProfile удаляет временный профиль браузера.
func CleanupProfile() error {
	return os.RemoveAll(TempProfileDir())
}

// LaunchWithProxy запускает изолированный Chromium-браузер через локальный SOCKS5-прокси без утечек DNS и QUIC.
func LaunchWithProxy(socksProxyAddr string) (string, error) {
	binPath, label := findBrowserBinary()
	if binPath == "" {
		return "", fmt.Errorf("не найден совместимый браузер (Chrome, Chromium, Яндекс Браузер или Edge)")
	}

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

func findBrowserBinary() (string, string) {
	if runtime.GOOS == "windows" {
		candidates := []struct {
			label string
			paths []string
		}{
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
		for _, c := range candidates {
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

	linuxCandidates := []struct {
		bin   string
		label string
	}{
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
	for _, c := range linuxCandidates {
		if p, err := exec.LookPath(c.bin); err == nil {
			return p, c.label
		}
	}
	return "", ""
}
