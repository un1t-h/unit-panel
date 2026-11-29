package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"vpnpanel/internal/routing"
)

// loadRoutingLists скачивает недостающие списки и возвращает домены и подсети.
func (a *Agent) loadRoutingLists(ctx context.Context, cfg *routingConf) (
	directDomains, proxyDomains, directCIDR, proxyCIDR []string, err error) {

	for _, ref := range cfg.Lists {
		path := listPath(ref.Key, ref.SHA)
		if _, statErr := os.Stat(path); statErr != nil {
			if fetchErr := a.fetchList(ctx, ref.Key, ref.SHA, path); fetchErr != nil {
				return nil, nil, nil, nil, fmt.Errorf("список %s: %w", ref.Key, fetchErr)
			}
		}
		items, readErr := readLines(path)
		if readErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("список %s: %w", ref.Key, readErr)
		}
		switch {
		case ref.Kind == "domain" && ref.Target == "direct":
			directDomains = append(directDomains, items...)
		case ref.Kind == "domain" && ref.Target == "proxy":
			proxyDomains = append(proxyDomains, items...)
		case ref.Kind == "cidr" && ref.Target == "direct":
			directCIDR = append(directCIDR, items...)
		case ref.Kind == "cidr" && ref.Target == "proxy":
			proxyCIDR = append(proxyCIDR, items...)
		}
	}
	return directDomains, proxyDomains, directCIDR, proxyCIDR, nil
}

// fetchList скачивает список у панели по mTLS.
func (a *Agent) fetchList(ctx context.Context, key, sha, dest string) error {
	client, err := a.httpClient()
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/api/agent/lists/%s?sha=%s", a.baseURL(), key, sha)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("панель ответила %d", resp.StatusCode)
	}
	tmp := dest + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

// readLines читает текстовый список, пропуская комментарии и пустые строки.
func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

// buildEngine собирает движок решений для DNS-прокси.
func buildEngine(cfg *routingConf, directDomains, proxyDomains []string) *routing.Engine {
	e := routing.NewEngine(cfg.Mode)
	e.TLDs = cfg.TLDs
	e.DirectDomains.AddAll(directDomains)
	e.ProxyDomains.AddAll(proxyDomains)
	for _, rule := range cfg.Rules {
		value := strings.TrimPrefix(rule.Value, ".")
		switch {
		case rule.Kind == "domain" && rule.Action == "direct":
			e.ManualDirectDomains.Add(value)
		case rule.Kind == "domain" && rule.Action == "proxy":
			e.ManualProxyDomains.Add(value)
		case rule.Kind == "cidr" && rule.Action == "direct":
			e.ManualDirectRanges.AddCIDR(value)
		case rule.Kind == "cidr" && rule.Action == "proxy":
			e.ManualProxyRanges.AddCIDR(value)
		}
	}
	e.ManualDirectRanges.Build()
	e.ManualProxyRanges.Build()
	return e
}

// routingDoc возвращает секцию маршрутизации из документа ревизии.
func routingDoc(doc []byte) (*routingConf, error) {
	var envelope struct {
		Routing *routingConf `json:"routing"`
	}
	if err := json.Unmarshal(doc, &envelope); err != nil {
		return nil, err
	}
	return envelope.Routing, nil
}
