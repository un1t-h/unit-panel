//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"vpnpanel/internal/protocol"
)

const defaultProbeURL = "https://speed.cloudflare.com/__down?bytes=1000000"

// markControl ставит SO_MARK на сокет: маршрут выбирается по метке выхода.
func markControl(mark int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
		}); err != nil {
			return err
		}
		return serr
	}
}

// probeExit измеряет RTT и скорость скачивания через конкретный выход.
func (a *Agent) probeExit(ctx context.Context, args protocol.ExitProbeArgs) protocol.Result {
	if args.Mark <= 0 {
		return protocol.Result{Error: "не передана метка выхода"}
	}
	if args.URL == "" {
		args.URL = defaultProbeURL
	}
	if args.TimeoutSec <= 0 || args.TimeoutSec > 60 {
		args.TimeoutSec = 20
	}
	u, err := url.Parse(args.URL)
	if err != nil || u.Host == "" {
		return protocol.Result{Error: "некорректный URL проверки"}
	}
	pctx, cancel := context.WithTimeout(ctx, time.Duration(args.TimeoutSec)*time.Second)
	defer cancel()

	dialer := &net.Dialer{Timeout: 8 * time.Second, Control: markControl(args.Mark)}
	data := protocol.ExitProbeData{}

	// Отдельное TCP-подключение даёт честный RTT без TLS/HTTP.
	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := "443"
		if u.Scheme == "http" {
			port = "80"
		}
		addr = net.JoinHostPort(addr, port)
	}
	start := time.Now()
	conn, err := dialer.DialContext(pctx, "tcp", addr)
	if err != nil {
		data.Error = err.Error()
		return probeResult(data)
	}
	data.RTTMs = int(time.Since(start).Milliseconds())
	_ = conn.Close()
	if args.RTTOnly {
		return probeResult(data)
	}

	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: time.Duration(args.TimeoutSec) * time.Second}
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, args.URL, nil)
	if err != nil {
		data.Error = err.Error()
		return probeResult(data)
	}
	resp, err := client.Do(req)
	if err != nil {
		data.Error = err.Error()
		return probeResult(data)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return probeResult(data)
	}

	start = time.Now()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
	elapsed := time.Since(start)
	if err != nil {
		data.Error = err.Error()
	}
	data.Bytes = n
	if elapsed > 0 && n > 0 {
		data.DownloadKbps = int(float64(n) * 8 / elapsed.Seconds() / 1000)
	}
	return probeResult(data)
}

func probeResult(data protocol.ExitProbeData) protocol.Result {
	raw, _ := json.Marshal(data)
	return protocol.Result{OK: data.Error == "", Error: data.Error, Data: raw}
}
