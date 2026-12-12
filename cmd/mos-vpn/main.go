package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Markhoodwink/mos-vpn/internal/browser"
	"github.com/Markhoodwink/mos-vpn/internal/engine"
	"github.com/Markhoodwink/mos-vpn/internal/state"
	"github.com/Markhoodwink/mos-vpn/internal/sysproxy"
	"github.com/Markhoodwink/mos-vpn/internal/web"
)

// Version — текущая версия приложения MOS-VPN.
const Version = "0.3.1"

func main() {
	showVersion := flag.Bool("version", false, "Показать версию программы и выйти")
	port := flag.Int("port", 18080, "Локальный порт веб-интерфейса (привязывается только к 127.0.0.1)")
	noOpen := flag.Bool("no-open", false, "Не открывать браузер автоматически при запуске")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mos-vpn v%s\n", Version)
		return
	}

	if *port <= 0 || *port > 65535 {
		fmt.Fprintf(os.Stderr, "Некорректный порт: %d\n", *port)
		os.Exit(1)
	}

	store, err := state.NewStore()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Предупреждение: не удалось инициализировать хранилище: %v\n", err)
	}

	mgr := engine.NewManager()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := web.NewServer(Version, mgr, store, stop)

	listenAddr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка запуска веб-панели на %s: %v\n", listenAddr, err)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	uiURL := fmt.Sprintf("http://%s", listenAddr)
	fmt.Printf("MOS-VPN v%s запущен.\n", Version)
	fmt.Printf("Панель управления: %s\n", uiURL)
	fmt.Println("Локальные прокси: HTTP 127.0.0.1:10809, SOCKS5 127.0.0.1:10808")

	if !*noOpen {
		go func() {
			time.Sleep(300 * time.Millisecond)
			if err := browser.OpenURL(uiURL); err != nil {
				mgr.AddLog("warn", fmt.Sprintf("Не удалось автоматически открыть браузер: %v", err))
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpServer.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
	case serveErr := <-errCh:
		if serveErr != nil {
			fmt.Fprintf(os.Stderr, "Ошибка HTTP-сервера: %v\n", serveErr)
		}
	}

	fmt.Println("\nЗавершение работы MOS-VPN...")
	_ = sysproxy.Disable()
	_ = mgr.Stop()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)

	fmt.Println("MOS-VPN остановлен, системный прокси сброшен. До встречи!")
}
