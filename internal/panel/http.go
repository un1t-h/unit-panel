package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vpnpanel/web"
)

type ctxKey int

const (
	ctxSession ctxKey = iota
	ctxActor
)

// handler собирает маршруты и оборачивает их middleware.
func (p *Panel) handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", p.handleHealth)
	mux.HandleFunc("GET /api/setup/status", p.handleSetupStatus)
	mux.HandleFunc("POST /api/setup/begin", p.handleSetupBegin)
	mux.HandleFunc("POST /api/setup/complete", p.handleSetupComplete)
	mux.HandleFunc("POST /api/login", p.handleLogin)

	mux.Handle("POST /api/logout", p.requireSession(http.HandlerFunc(p.handleLogout)))
	mux.Handle("GET /api/me", p.requireSession(http.HandlerFunc(p.handleMe)))
	mux.Handle("POST /api/me/password", p.requireSession(http.HandlerFunc(p.handlePasswordChange)))
	mux.Handle("GET /api/me/sessions", p.requireSession(http.HandlerFunc(p.handleSessionsList)))
	mux.Handle("DELETE /api/me/sessions/{id}", p.requireSession(http.HandlerFunc(p.handleSessionDelete)))
	mux.Handle("POST /api/me/sessions/revoke-others", p.requireSession(http.HandlerFunc(p.handleSessionsRevokeOthers)))
	mux.Handle("POST /api/me/totp/rotate", p.requireSession(http.HandlerFunc(p.handleTOTPRotate)))

	mux.Handle("GET /api/audit", p.requireSession(http.HandlerFunc(p.handleAudit)))
	mux.Handle("GET /api/events", p.requireSession(http.HandlerFunc(p.handleEvents)))
	mux.Handle("GET /api/system", p.requireSession(http.HandlerFunc(p.handleSystem)))
	mux.Handle("GET /api/access", p.requireSession(http.HandlerFunc(p.handleAccessGet)))
	mux.Handle("PUT /api/access", p.requireSession(http.HandlerFunc(p.handleAccessPut)))

	mux.Handle("GET /api/nodes", p.requireSession(http.HandlerFunc(p.handleNodesList)))
	mux.Handle("POST /api/nodes/probe", p.requireSession(http.HandlerFunc(p.handleNodeProbe)))
	mux.Handle("POST /api/nodes", p.requireSession(http.HandlerFunc(p.handleNodeCreate)))
	mux.Handle("GET /api/nodes/{id}", p.requireSession(http.HandlerFunc(p.handleNodeGet)))
	mux.Handle("DELETE /api/nodes/{id}", p.requireSession(http.HandlerFunc(p.handleNodeDelete)))
	mux.Handle("PATCH /api/nodes/{id}", p.requireSession(http.HandlerFunc(p.handleNodeUpdate)))
	mux.Handle("GET /api/nodes/{id}/status", p.requireSession(http.HandlerFunc(p.handleNodeStatus)))
	mux.Handle("POST /api/nodes/{id}/refresh", p.requireSession(http.HandlerFunc(p.handleNodeRefresh)))
	mux.Handle("GET /api/nodes/{id}/logs", p.requireSession(http.HandlerFunc(p.handleNodeLogs)))
	mux.Handle("GET /api/jobs/{id}", p.requireSession(http.HandlerFunc(p.handleJob)))

	mux.Handle("GET /api/nodes/{id}/services", p.requireSession(http.HandlerFunc(p.handleNodeServices)))
	mux.Handle("GET /api/nodes/{id}/awg-dump", p.requireSession(http.HandlerFunc(p.handleNodeAWGDump)))
	mux.Handle("POST /api/nodes/{id}/apply", p.requireSession(http.HandlerFunc(p.handleNodeApply)))
	mux.Handle("POST /api/nodes/{id}/update-agent", p.requireSession(http.HandlerFunc(p.handleNodeUpdateAgent)))

	mux.Handle("GET /api/clients", p.requireSession(http.HandlerFunc(p.handleClientsList)))
	mux.Handle("POST /api/clients", p.requireSession(http.HandlerFunc(p.handleClientCreate)))
	mux.Handle("GET /api/clients/{id}", p.requireSession(http.HandlerFunc(p.handleClientDetail)))
	mux.Handle("POST /api/clients/{id}/enable", p.requireSession(http.HandlerFunc(p.handleClientEnable)))
	mux.Handle("DELETE /api/clients/{id}", p.requireSession(http.HandlerFunc(p.handleClientDelete)))
	mux.Handle("POST /api/clients/{id}/profiles", p.requireSession(http.HandlerFunc(p.handleProfileAdd)))
	mux.Handle("POST /api/profiles/{id}/revoke", p.requireSession(http.HandlerFunc(p.handleProfileRevoke)))
	mux.Handle("GET /api/profiles/{id}/config", p.requireSession(http.HandlerFunc(p.handleProfileConfig)))
	mux.Handle("GET /api/profiles/{id}/qr.png", p.requireSession(http.HandlerFunc(p.handleProfileQR)))
	mux.Handle("POST /api/profiles/{id}/share", p.requireSession(http.HandlerFunc(p.handleProfileShare)))
	mux.Handle("PATCH /api/profiles/{id}", p.requireSession(http.HandlerFunc(p.handleProfileRename)))
	mux.Handle("DELETE /api/profiles/{id}", p.requireSession(http.HandlerFunc(p.handleProfileDelete)))
	mux.Handle("PUT /api/profiles/{id}/exit", p.requireSession(http.HandlerFunc(p.handleProfileExitSet)))
	mux.Handle("DELETE /api/profiles/{id}/exit", p.requireSession(http.HandlerFunc(p.handleProfileExitClear)))
	mux.Handle("GET /api/exits/history", p.requireSession(http.HandlerFunc(p.handleExitHistory)))

	mux.Handle("GET /api/links", p.requireSession(http.HandlerFunc(p.handleLinksList)))
	mux.Handle("POST /api/links", p.requireSession(http.HandlerFunc(p.handleLinkCreate)))
	mux.Handle("DELETE /api/links/{id}", p.requireSession(http.HandlerFunc(p.handleLinkDelete)))
	mux.Handle("GET /api/topology", p.requireSession(http.HandlerFunc(p.handleTopology)))
	mux.Handle("POST /api/chains", p.requireSession(http.HandlerFunc(p.handleChainCreate)))
	mux.Handle("PATCH /api/chains/{id}", p.requireSession(http.HandlerFunc(p.handleChainUpdate)))
	mux.Handle("PUT /api/chains/{id}", p.requireSession(http.HandlerFunc(p.handleChainUpdate)))
	mux.Handle("DELETE /api/chains/{id}", p.requireSession(http.HandlerFunc(p.handleChainDelete)))

	mux.Handle("GET /api/routing", p.requireSession(http.HandlerFunc(p.handleRoutingState)))
	mux.Handle("GET /api/routing/plan", p.requireSession(http.HandlerFunc(p.handleRoutingPlan)))
	mux.Handle("POST /api/rules", p.requireSession(http.HandlerFunc(p.handleRuleCreate)))
	mux.Handle("DELETE /api/rules/{id}", p.requireSession(http.HandlerFunc(p.handleRuleDelete)))
	mux.Handle("GET /api/backups", p.requireSession(http.HandlerFunc(p.handleBackupList)))
	mux.Handle("POST /api/backups", p.requireSession(http.HandlerFunc(p.handleBackupCreate)))
	mux.Handle("GET /api/backups/{name}", p.requireSession(http.HandlerFunc(p.handleBackupDownload)))
	mux.Handle("PUT /api/backups/schedule", p.requireSession(http.HandlerFunc(p.handleBackupSchedule)))
	mux.Handle("POST /api/backups/import", p.requireSession(http.HandlerFunc(p.handleBackupImport)))
	mux.Handle("POST /api/transfer", p.requireSession(http.HandlerFunc(p.handleTransfer)))
	mux.Handle("GET /api/stats/series", p.requireSession(http.HandlerFunc(p.handleStatsSeries)))
	mux.Handle("GET /api/stats/top", p.requireSession(http.HandlerFunc(p.handleStatsTop)))
	mux.Handle("GET /api/stats/status", p.requireSession(http.HandlerFunc(p.handleStatsStatus)))
	mux.Handle("POST /api/lists/refresh", p.requireSession(http.HandlerFunc(p.handleListsRefresh)))
	mux.Handle("PUT /api/lists/{key}", p.requireSession(http.HandlerFunc(p.handleListToggle)))

	// Страница передачи конфигурации: без авторизации, доступ по одноразовому токену.
	mux.HandleFunc("GET /s/{token}", p.handleSharePage)
	mux.HandleFunc("GET /s/{token}/config.conf", p.handleShareConfig)
	mux.HandleFunc("GET /s/{token}/qr.png", p.handleShareQR)

	mux.Handle("/", p.uiHandler())

	return p.recoverer(p.accessLog(p.securityHeaders(mux)))
}

// --- middleware ---------------------------------------------------------

func (p *Panel) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				p.log.Error("паника в обработчике", "panic", rec, "path", r.URL.Path)
				writeErr(w, http.StatusInternalServerError, "internal", "внутренняя ошибка")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (p *Panel) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		// Логируем только API и ошибки, чтобы не засорять журнал статикой.
		if strings.HasPrefix(r.URL.Path, "/api/") || sw.status >= 400 {
			p.log.Info("http",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.status,
				"ip", p.clientIP(r),
				"dur_ms", time.Since(start).Milliseconds(),
			)
		}
	})
}

func (p *Panel) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "+
				"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if p.tlsEnabled() {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// requireSession проверяет cookie сессии и CSRF для изменяющих запросов.
func (p *Panel) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(cookieName)
		if err != nil || cookie.Value == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "требуется вход")
			return
		}
		sess, err := p.st.SessionByID(r.Context(), cookie.Value)
		if err != nil {
			if errors.Is(err, errNotFound) {
				p.clearSessionCookie(w)
				writeErr(w, http.StatusUnauthorized, "unauthorized", "сессия истекла")
				return
			}
			writeErr(w, http.StatusInternalServerError, "internal", "ошибка чтения сессии")
			return
		}
		if p.now().Sub(time.Unix(sess.LastSeenAt, 0)) > sessionIdleTTL {
			_ = p.st.DeleteSession(r.Context(), sess.ID)
			p.clearSessionCookie(w)
			writeErr(w, http.StatusUnauthorized, "idle", "сессия закрыта из-за неактивности")
			return
		}
		if isUnsafe(r.Method) {
			if !p.sameOrigin(r) {
				writeErr(w, http.StatusForbidden, "origin", "запрос с чужого источника отклонён")
				return
			}
			if !constantTimeEqual(r.Header.Get("X-CSRF-Token"), sess.CSRF) {
				writeErr(w, http.StatusForbidden, "csrf", "неверный CSRF-токен")
				return
			}
		}
		_ = p.st.TouchSession(r.Context(), sess.ID, p.now().Unix())

		ctx := context.WithValue(r.Context(), ctxSession, &sessionInfo{
			ID:        sess.ID,
			CSRF:      sess.CSRF,
			ExpiresAt: sess.ExpiresAt,
		})
		if admin, err := p.st.Admin(r.Context()); err == nil {
			ctx = context.WithValue(ctx, ctxActor, admin.Username)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (p *Panel) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		// Клиенты без Origin (curl, тесты) допускаются только с валидным CSRF-токеном,
		// который уже проверен вызывающей стороной.
		return true
	}
	host := r.Host
	if p.cfg.TrustProxy {
		if h := r.Header.Get("X-Forwarded-Host"); h != "" {
			host = h
		}
	}
	u := origin
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	return strings.EqualFold(u, host)
}

// --- helpers ------------------------------------------------------------

func (p *Panel) clientIP(r *http.Request) string {
	if p.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if i := strings.IndexByte(xff, ','); i > 0 {
				return strings.TrimSpace(xff[:i])
			}
			return strings.TrimSpace(xff)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (p *Panel) userAgent(r *http.Request) string {
	ua := r.Header.Get("User-Agent")
	if len(ua) > 300 {
		ua = ua[:300]
	}
	return ua
}

func (p *Panel) session(r *http.Request) *sessionInfo {
	if v, ok := r.Context().Value(ctxSession).(*sessionInfo); ok {
		return v
	}
	return nil
}

func (p *Panel) actor(r *http.Request) string {
	if v, ok := r.Context().Value(ctxActor).(string); ok {
		return v
	}
	return "unknown"
}

func (p *Panel) audit(r *http.Request, action, target, result, details string) {
	err := p.st.AddAudit(r.Context(), auditEntry(action, target, result, details, p.clientIP(r), p.userAgent(r), p.actor(r)))
	if err != nil {
		p.log.Warn("запись аудита", "error", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiError{Code: code, Message: message})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("лишние данные в запросе")
	}
	return nil
}

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func queryInt(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
} // uiHandler отдаёт встроенный интерфейс; неизвестные пути ведут на index.html.
func (p *Panel) uiHandler() http.Handler {
	dist, err := fs.Sub(web.FS, "dist")
	if err != nil {
		p.log.Error("встроенный интерфейс недоступен", "error", err)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "интерфейс не собран", http.StatusInternalServerError)
		})
	}
	files := http.FileServerFS(dist)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = "index.html"
		}
		if info, err := fs.Stat(dist, name); err == nil && !info.IsDir() {
			if strings.HasPrefix(name, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			files.ServeHTTP(w, r)
			return
		}
		index, err := fs.ReadFile(dist, "index.html")
		if err != nil {
			http.Error(w, "интерфейс не собран", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}
