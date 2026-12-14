package engine

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/state"
	"github.com/Markhoodwink/mos-vpn/internal/sub"
	xlog "github.com/xtls/xray-core/common/log"
)

func TestLogRingBufferCap(t *testing.T) {
	m := NewManager()
	for i := 0; i < 250; i++ {
		m.AddLog("info", fmt.Sprintf("msg-%d", i))
	}
	logs := m.Logs()
	if len(logs) != maxLogEntries {
		t.Fatalf("expected %d logs, got %d", maxLogEntries, len(logs))
	}
	if logs[len(logs)-1].Message != "msg-249" {
		t.Fatalf("expected last message msg-249, got %s", logs[len(logs)-1].Message)
	}
}

func TestManagerStartStatusStop(t *testing.T) {
	m := NewManager()
	node := sub.ServerNode{
		ID:       "test-node",
		Name:     "Test-VLESS",
		Protocol: "vless",
		Host:     "127.0.0.1",
		Port:     443,
		UUID:     "11111111-2222-3333-4444-555555555555",
		Network:  "tcp",
		Security: "none",
	}

	if err := m.Start(node, ""); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		_ = m.Stop()
	}()

	st := m.Status()
	if !st.Connected || st.ActiveServer == nil || st.ActiveServer.Name != "Test-VLESS" {
		t.Fatalf("unexpected status after Start: %+v", st)
	}

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", sub.HTTPProxyAddr, sub.HTTPProxyPort), 2*time.Second)
	if err != nil {
		t.Fatalf("expected local HTTP proxy port to listen: %v", err)
	}
	_ = conn.Close()

	if err := m.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	stAfter := m.Status()
	if stAfter.Connected || stAfter.ActiveServer != nil {
		t.Fatalf("expected disconnected status after Stop: %+v", stAfter)
	}
}

func TestMeasureLatency(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	servers := []sub.ServerNode{
		{ID: "ok", Name: "Local-OK", Host: "127.0.0.1", Port: tcpAddr.Port},
		{ID: "bad", Name: "Local-Bad", Host: "127.0.0.1", Port: 1},
	}

	results := MeasureLatency(context.Background(), servers)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if !results[0].Reachable || results[0].LatencyMs <= 0 {
		t.Fatalf("expected ok server reachable, got %+v", results[0])
	}
	if results[1].Reachable {
		t.Fatalf("expected bad server unreachable, got %+v", results[1])
	}
}

func TestStateStoreSaveLoadWipe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mos-vpn")
	store := state.NewStoreWithDir(dir)

	want := state.AppState{
		SubscriptionURL:  "https://example.com/sub",
		SubscriptionHost: "example.com",
		SelectedServerID: "n1",
		SysProxyEnabled:  true,
		Servers: []sub.ServerNode{
			{ID: "n1", Name: "Node 1", Protocol: "vless", Host: "1.2.3.4", Port: 443},
		},
	}

	if err := store.Save(want); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if got.SubscriptionURL != want.SubscriptionURL || len(got.Servers) != 1 || !got.SysProxyEnabled {
		t.Fatalf("loaded state mismatch: %+v", got)
	}

	if err := store.WipeAll(); err != nil {
		t.Fatalf("WipeAll error: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected directory to be removed after WipeAll, stat err=%v", err)
	}
}

func TestManagerSuppressesGRPCDeprecationUnlessDebug(t *testing.T) {
	m := NewManager()
	h := &managerLogHandler{mgr: m}

	grpcWarn := &xlog.GeneralMessage{
		Severity: xlog.Severity_Warning,
		Content:  "The feature gRPC transport is deprecated and will be removed.",
	}
	otherWarn := &xlog.GeneralMessage{
		Severity: xlog.Severity_Warning,
		Content:  "TLS handshake failed on remote server",
	}

	// При debugLogs=false предупреждение gRPC должно подавляться, а обычное предупреждение — оставаться.
	m.SetDebugLogs(false)
	h.Handle(grpcWarn)
	h.Handle(otherWarn)

	foundGRPC := false
	foundOther := false
	for _, entry := range m.Logs() {
		if strings.Contains(entry.Message, "The feature gRPC transport") {
			foundGRPC = true
		}
		if strings.Contains(entry.Message, "TLS handshake failed") {
			foundOther = true
		}
	}
	if foundGRPC {
		t.Fatalf("expected gRPC deprecation warning to be suppressed when debugLogs=false")
	}
	if !foundOther {
		t.Fatalf("expected non-gRPC warning to remain visible when debugLogs=false")
	}

	// При debugLogs=true предупреждение gRPC должно попадать в журнал.
	m.SetDebugLogs(true)
	h.Handle(grpcWarn)
	foundGRPC = false
	for _, entry := range m.Logs() {
		if strings.Contains(entry.Message, "The feature gRPC transport") {
			foundGRPC = true
			break
		}
	}
	if !foundGRPC {
		t.Fatalf("expected gRPC deprecation warning to be logged when debugLogs=true")
	}
}
