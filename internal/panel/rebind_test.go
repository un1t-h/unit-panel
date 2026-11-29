package panel

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"vpnpanel/internal/config"
)

// freeAddr возвращает свободный адрес 127.0.0.1:port.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func waitHealthy(t *testing.T, addr string) {
	t.Helper()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, err := client.Get("http://" + addr + "/api/health")
		if err == nil {
			var body map[string]any
			_ = json.NewDecoder(res.Body).Decode(&body)
			res.Body.Close()
			if res.StatusCode == http.StatusOK && body["status"] == "ok" {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("панель не отвечает на %s", addr)
}

// TestRebindKeepsServing проверяет, что смена адреса не завершает процесс.
func TestRebindKeepsServing(t *testing.T) {
	cfg := config.Config{
		DataDir: t.TempDir(),
		Listen:  "127.0.0.1:0",
		TLS:     config.TLSOff,
		Mode:    config.ModeSeparate,
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := New(context.Background(), cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- p.Serve(ctx) }()

	first := p.Listener()
	deadline := time.Now().Add(5 * time.Second)
	for p.Listener() == "127.0.0.1:0" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	first = p.Listener()
	if first == "127.0.0.1:0" {
		t.Fatal("listener не был создан")
	}
	waitHealthy(t, first)

	second := freeAddr(t)
	if err := p.Rebind(ctx, second, config.TLSOff); err != nil {
		t.Fatalf("Rebind: %v", err)
	}
	waitHealthy(t, second)

	// Процесс не должен завершиться из-за закрытия старого listener.
	select {
	case err := <-done:
		t.Fatalf("Serve завершился после смены адреса: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	// Старый адрес должен быть закрыт.
	conn, err := net.DialTimeout("tcp", first, 500*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatalf("старый адрес %s продолжает принимать соединения", first)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve вернул ошибку при остановке: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve не остановился по отмене контекста")
	}
}
