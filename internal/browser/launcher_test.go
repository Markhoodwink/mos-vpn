package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFirefoxUserJS(t *testing.T) {
	dir := t.TempDir()
	if err := WriteFirefoxUserJS(dir, "127.0.0.1:10808"); err != nil {
		t.Fatalf("WriteFirefoxUserJS error: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "user.js"))
	if err != nil {
		t.Fatalf("read user.js: %v", err)
	}
	content := string(raw)

	wants := []string{
		`user_pref("network.proxy.type", 1);`,
		`user_pref("network.proxy.socks", "127.0.0.1");`,
		`user_pref("network.proxy.socks_port", 10808);`,
		`user_pref("network.proxy.socks_version", 5);`,
		`user_pref("network.proxy.socks_remote_dns", true);`,
		`user_pref("network.http.http3.enabled", false);`,
	}
	for _, want := range wants {
		if !strings.Contains(content, want) {
			t.Fatalf("expected %s in user.js, got:\n%s", want, content)
		}
	}
}

func TestDetectBrowsersDoesNotPanic(t *testing.T) {
	_ = DetectBrowsers()
}
