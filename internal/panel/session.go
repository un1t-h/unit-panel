package panel

import (
	"context"
	"net/http"
	"time"

	"vpnpanel/internal/secret"
	"vpnpanel/internal/store"
)

var errNotFound = store.ErrNotFound

// sessionInfo — сессия, положенная в контекст запроса.
type sessionInfo struct {
	ID        string
	CSRF      string
	ExpiresAt int64
}

// startSession создаёт сессию и выставляет cookie.
func (p *Panel) startSession(ctx context.Context, w http.ResponseWriter, r *http.Request) (*sessionInfo, error) {
	id, err := secret.Token(32)
	if err != nil {
		return nil, err
	}
	csrf, err := secret.Token(24)
	if err != nil {
		return nil, err
	}
	nowT := p.now()
	sess := store.Session{
		ID:         id,
		CSRF:       csrf,
		CreatedAt:  nowT.Unix(),
		LastSeenAt: nowT.Unix(),
		ExpiresAt:  nowT.Add(sessionTTL).Unix(),
		IP:         p.clientIP(r),
		UserAgent:  p.userAgent(r),
	}
	if err := p.st.CreateSession(ctx, sess); err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   p.tlsEnabled(),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(sess.ExpiresAt, 0),
	})
	return &sessionInfo{ID: id, CSRF: csrf, ExpiresAt: sess.ExpiresAt}, nil
}

func (p *Panel) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   p.tlsEnabled(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// auditEntry собирает запись аудита.
func auditEntry(action, target, result, details, ip, ua, actor string) store.AuditEntry {
	if actor == "" {
		actor = "anonymous"
	}
	return store.AuditEntry{
		Actor:     actor,
		Action:    action,
		Target:    target,
		Result:    result,
		Details:   details,
		IP:        ip,
		UserAgent: ua,
	}
}

// auditAs пишет запись аудита от указанного действующего лица
// (нужно там, где сессии ещё нет: первичная настройка).
func (p *Panel) auditAs(r *http.Request, actor, action, target, result, details string) {
	if err := p.st.AddAudit(r.Context(), auditEntry(action, target, result, details,
		p.clientIP(r), p.userAgent(r), actor)); err != nil {
		p.log.Warn("запись аудита", "error", err)
	}
}
