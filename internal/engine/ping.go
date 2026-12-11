package engine

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/sub"
)

const pingTimeout = 3 * time.Second

// PingResult содержит результат измерения TCP-задержки до одного сервера.
type PingResult struct {
	ServerID  string `json:"serverId"`
	LatencyMs int64  `json:"latencyMs"`
	Reachable bool   `json:"reachable"`
	Error     string `json:"error,omitempty"`
}

// MeasureLatency проверяет TCP-доступность и задержку для списка серверов параллельно.
func MeasureLatency(ctx context.Context, servers []sub.ServerNode) []PingResult {
	results := make([]PingResult, len(servers))
	if len(servers) == 0 {
		return results
	}

	workers := 10
	if len(servers) < workers {
		workers = len(servers)
	}

	jobs := make(chan int, len(servers))
	for i := range servers {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				srv := servers[idx]
				results[idx] = pingSingle(ctx, srv)
			}
		}()
	}
	wg.Wait()
	return results
}

func pingSingle(ctx context.Context, srv sub.ServerNode) PingResult {
	if srv.Host == "" || srv.Port <= 0 {
		return PingResult{
			ServerID:  srv.ID,
			Reachable: false,
			Error:     "некорректный адрес",
		}
	}

	addr := net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port))
	dialCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()

	start := time.Now()
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return PingResult{
			ServerID:  srv.ID,
			Reachable: false,
			Error:     fmt.Sprintf("недоступен: %v", err),
		}
	}
	_ = conn.Close()

	if elapsed < 1 {
		elapsed = 1
	}
	return PingResult{
		ServerID:  srv.ID,
		LatencyMs: elapsed,
		Reachable: true,
	}
}
