package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/proxy"

	"vpnpanel/internal/routing"
)

// DNS-прокси узла: решает, куда направить трафик к домену, и наполняет
// nftables-наборы адресами. Клиенты входного узла получают этот адрес в конфиге.
type dnsState struct {
	mu     sync.RWMutex
	engine *routing.Engine
	cfg    *routingConf
	server *dns.Server
	udp    *dns.Server
}

var dnsMu sync.Mutex

// setEngine сохраняет движок решений.
func (a *Agent) setEngine(e *routing.Engine, cfg *routingConf) {
	dnsMu.Lock()
	defer dnsMu.Unlock()
	a.dnsEngine = e
	a.cfgRouting = cfg
}

// startDNS поднимает DNS-прокси на VPN-адресе узла.
func (a *Agent) startDNS(ctx context.Context, cfg *routingConf) {
	if cfg.DNSListen == "" {
		return
	}
	a.stopDNS()

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		a.handleDNS(w, req)
	})

	udp := &dns.Server{Addr: cfg.DNSListen, Net: "udp", Handler: handler}
	tcp := &dns.Server{Addr: cfg.DNSListen, Net: "tcp", Handler: handler}

	a.dnsMu.Lock()
	a.dnsServers = []*dns.Server{udp, tcp}
	a.dnsMu.Unlock()

	go func() {
		if err := udp.ListenAndServe(); err != nil {
			a.log.Warn("DNS (udp) остановлен", "addr", cfg.DNSListen, "error", err)
		}
	}()
	go func() {
		if err := tcp.ListenAndServe(); err != nil {
			a.log.Warn("DNS (tcp) остановлен", "addr", cfg.DNSListen, "error", err)
		}
	}()
	a.log.Info("DNS-прокси запущен", "addr", cfg.DNSListen, "mode", cfg.Mode)
}

// stopDNS останавливает DNS-прокси.
func (a *Agent) stopDNS() {
	a.dnsMu.Lock()
	servers := a.dnsServers
	a.dnsServers = nil
	a.dnsMu.Unlock()
	for _, s := range servers {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.ShutdownContext(ctx)
		cancel()
	}
}

// handleDNS отвечает клиенту, решая судьбу домена и запоминая адреса в наборах.
func (a *Agent) handleDNS(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) == 0 {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeFormatError))
		return
	}
	q := req.Question[0]
	action := routing.Direct
	a.dnsEngineMu.RLock()
	engine := a.dnsEngine
	a.dnsEngineMu.RUnlock()
	if engine != nil && q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
		if engine != nil {
			action = engine.DecideDomain(q.Name)
		}
	}

	resp, err := a.resolve(req, action)
	if err != nil {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeServerFailure))
		return
	}

	// Наполняем наборы: решение по домену важнее решения по IP.
	if engine != nil {
		set := "dyn_direct4"
		if action == routing.Proxy {
			set = "dyn_proxy4"
		}
		var addrs []string
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *dns.A:
				addrs = append(addrs, v.A.String())
			case *dns.AAAA:
				// IPv6 в v1 не маршрутизируется.
			}
		}
		if len(addrs) > 0 {
			if err := a.nftAddElements(context.Background(), set, addrs); err != nil {
				a.log.Debug("не удалось добавить адреса в набор", "set", set, "error", err)
			}
		}
	}
	_ = w.WriteMsg(resp)
}

// resolve отправляет запрос вверх: домены «через цепочку» резолвятся по DoH
// через SOCKS-прокси клиента TrustTunnel (если он есть), остальные — напрямую.
func (a *Agent) resolve(req *dns.Msg, action string) (*dns.Msg, error) {
	if action == "proxy" {
		// Через цепочку: DoH поверх SOCKS-прокси клиента TrustTunnel.
		// Ошибку или пустой ответ считаем неудачей и уходим на обычный резолвер.
		if msg, err := a.resolveDoH(req); err == nil && usable(msg) {
			return msg, nil
		} else if err != nil {
			a.log.Debug("DoH через цепочку недоступен", "error", err)
		}
	}
	client := &dns.Client{Timeout: 5 * time.Second, Net: "udp"}
	lastErr := error(nil)
	for _, upstream := range a.upstreams {
		resp, _, err := client.Exchange(req, upstream)
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("нет DNS-серверов")
	}
	return nil, lastErr
}

// resolveDoH разрешает запрос через DNS-over-HTTPS поверх SOCKS.
func (a *Agent) resolveDoH(req *dns.Msg) (*dns.Msg, error) {
	socksAddr := "127.0.0.1:1080"
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second}

	packed, err := req.Pack()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://1.1.1.1/dns-query", bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	var msg dns.Msg
	if err := msg.Unpack(body); err != nil {
		return nil, err
	}
	return &msg, nil
}

// usable — ответ пригоден (нет ошибки и есть записи).
func usable(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	if msg.Rcode != dns.RcodeSuccess {
		return false
	}
	return len(msg.Answer) > 0
}

// normalizeUpstreams приводит адреса DNS-серверов к виду host:port.
func normalizeUpstreams(in []string) []string {
	var out []string
	for _, u := range in {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(u); err != nil {
			u = net.JoinHostPort(u, "53")
		}
		out = append(out, u)
	}
	if len(out) == 0 {
		out = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return out
}
