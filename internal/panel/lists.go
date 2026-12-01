package panel

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vpnpanel/internal/store"
)

// Пределы размеров списков: защита от гигантских наборов в базе и в nftables.
const (
	maxDomainEntries = 60000
	maxCIDREntries   = 30000
)

// RefreshLists скачивает включённые списки. При неудаче сохраняется прежняя
// версия, а ошибка фиксируется в источнике (ТЗ §8.2).
func (p *Panel) RefreshLists(ctx context.Context) {
	sources, err := p.st.ListSources(ctx)
	if err != nil {
		p.log.Warn("списки: чтение источников", "error", err)
		return
	}
	client := &http.Client{Timeout: 60 * time.Second}
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "vpnpanel/"+versionStringForAgent())
		resp, err := client.Do(req)
		if err != nil {
			_ = p.st.FailListFetch(ctx, src.Key, err.Error())
			p.log.Warn("список не загружен", "key", src.Key, "error", err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			_ = p.st.FailListFetch(ctx, src.Key, fmt.Sprintf("HTTP %d", resp.StatusCode))
			continue
		}
		entries, parseErr := parseList(src.Kind, body)
		if parseErr != nil {
			_ = p.st.FailListFetch(ctx, src.Key, parseErr.Error())
			continue
		}
		if len(entries) == 0 {
			_ = p.st.FailListFetch(ctx, src.Key, "пустой список")
			continue
		}
		joined := strings.Join(entries, "\n")
		sum := sha256.Sum256([]byte(joined))
		packed, err := compress([]byte(joined))
		if err != nil {
			_ = p.st.FailListFetch(ctx, src.Key, err.Error())
			continue
		}
		if err := p.st.SaveListContent(ctx, src.Key, packed, hex.EncodeToString(sum[:]), len(entries)); err != nil {
			p.log.Warn("список не сохранён", "key", src.Key, "error", err)
			continue
		}
		p.log.Info("список обновлён", "key", src.Key, "entries", len(entries))
	}

	// Новые версии списков должны доехать до входных узлов, иначе они
	// применятся только после ручного apply или переподключения агента.
	applyCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	p.reapplyEntryNodes(applyCtx)
}

// parseList нормализует текстовый список.
func parseList(kind string, raw []byte) ([]string, error) {
	seen := map[string]struct{}{}
	limit := maxDomainEntries
	if kind == store.KindCIDR {
		limit = maxCIDREntries
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		line = strings.Fields(line)[0]
		if kind == store.KindDomain {
			line = strings.ToLower(strings.TrimPrefix(line, "."))
			if strings.ContainsAny(line, " /\\") {
				continue
			}
		} else if !strings.Contains(line, "/") && strings.Count(line, ".") != 3 {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		out = append(out, line)
		if len(out) >= limit {
			break
		}
	}
	return out, sc.Err()
}

func compress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decompress(data []byte) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

// listsLoop обновляет списки при старте и далее раз в сутки.
func (p *Panel) listsLoop(ctx context.Context) {
	if err := p.st.EnsureListSources(ctx); err != nil {
		p.log.Warn("источники списков", "error", err)
	}
	p.RefreshLists(ctx)

	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.RefreshLists(ctx)
		}
	}
}

// handleAgentList отдаёт список агенту (только по mTLS).
func (p *Panel) handleAgentList(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeErr(w, http.StatusUnauthorized, "no_client_cert", "нужен клиентский сертификат")
		return
	}
	if _, ok := p.nodeIDFromCert(r.TLS.PeerCertificates[0]); !ok {
		writeErr(w, http.StatusForbidden, "unknown_node", "сертификат не принадлежит узлу")
		return
	}
	key := r.PathValue("key")
	packed, sum, err := p.st.ListContent(r.Context(), key)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "список не найден")
		return
	}
	if want := r.URL.Query().Get("sha"); want != "" && want != sum {
		writeErr(w, http.StatusConflict, "sha_mismatch", "содержимое списка изменилось")
		return
	}
	raw, err := decompress(packed)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "список повреждён")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-SHA256", sum)
	_, _ = w.Write(raw)
}

// versionStringForAgent — User-Agent для загрузки списков.
func versionStringForAgent() string { return "0.1" }
