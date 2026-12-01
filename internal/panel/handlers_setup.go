package panel

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vpnpanel/internal/auth"
	"vpnpanel/internal/version"
)

// pendingSetup — начатая, но не завершённая первичная настройка.
type pendingSetup struct {
	token        string
	username     string
	passwordHash string
	totpSecret   string
	expires      time.Time
}

// setupState держит незавершённую настройку. Хранится в памяти: панель не запущена
// в работу, пока администратор не создан.
type setupState struct {
	mu      sync.Mutex
	pending *pendingSetup
}

var setupStore setupState

func (p *Panel) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	has, err := p.st.HasAdmin(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "ошибка базы")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_setup":      !has,
		"version":          version.Version,
		"protocol_version": version.ProtocolVersion,
	})
}

type setupBeginRequest struct {
	Token    string `json:"token"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (p *Panel) handleSetupBegin(w http.ResponseWriter, r *http.Request) {
	has, err := p.st.HasAdmin(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "ошибка базы")
		return
	}
	if has {
		writeErr(w, http.StatusConflict, "already_configured", "панель уже настроена")
		return
	}
	if ok, wait := p.limiter.Allow(p.clientIP(r)); !ok {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "повторите через "+humanDuration(wait))
		return
	}

	var req setupBeginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	wantToken, err := p.SetupToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "no_token", "код настройки отсутствует, перезапустите панель")
		return
	}
	if !constantTimeEqual(strings.TrimSpace(req.Token), wantToken) {
		p.limiter.Fail(p.clientIP(r))
		p.audit(r, "setup.begin", "admin", "fail", "неверный код настройки")
		writeErr(w, http.StatusForbidden, "invalid_token", "код первичной настройки неверен")
		return
	}
	if req.Username == "" || len(req.Username) > 64 {
		writeErr(w, http.StatusBadRequest, "bad_username", "имя администратора должно быть от 1 до 64 символов")
		return
	}
	if err := auth.CheckPasswordPolicy(req.Password, req.Username); err != nil {
		writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	hash, err := p.hashPassword(r.Context(), req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось хэшировать пароль")
		return
	}
	totpSecret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать секрет")
		return
	}

	setupStore.mu.Lock()
	setupStore.pending = &pendingSetup{
		token:        wantToken,
		username:     req.Username,
		passwordHash: hash,
		totpSecret:   totpSecret,
		expires:      p.now().Add(20 * time.Minute),
	}
	setupStore.mu.Unlock()

	p.limiter.Success(p.clientIP(r))
	p.audit(r, "setup.begin", req.Username, "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"username":    req.Username,
		"totp_secret": totpSecret,
		"otpauth_url": auth.TOTPURL("VPN Panel", req.Username, totpSecret),
	})
}

type setupCompleteRequest struct {
	Token string `json:"token"`
	Code  string `json:"code"`
}

func (p *Panel) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	var req setupCompleteRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	setupStore.mu.Lock()
	pending := setupStore.pending
	setupStore.mu.Unlock()
	if pending == nil || p.now().After(pending.expires) {
		writeErr(w, http.StatusConflict, "no_pending_setup", "начните настройку заново")
		return
	}
	if !constantTimeEqual(strings.TrimSpace(req.Token), pending.token) {
		writeErr(w, http.StatusForbidden, "invalid_token", "код первичной настройки неверен")
		return
	}
	if !auth.VerifyTOTP(pending.totpSecret, req.Code, p.now(), 1) {
		p.limiter.Fail(p.clientIP(r))
		writeErr(w, http.StatusForbidden, "invalid_code", "код из приложения-аутентификатора неверен")
		return
	}
	encrypted, err := p.totpBox.Seal([]byte(pending.totpSecret))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить секрет")
		return
	}
	codes, hashes, err := newRecoveryCodes(10)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать коды восстановления")
		return
	}
	if err := p.st.CreateAdmin(r.Context(), pending.username, pending.passwordHash, encrypted, hashes); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать администратора")
		return
	}
	setupStore.mu.Lock()
	setupStore.pending = nil
	setupStore.mu.Unlock()

	_ = os.Remove(filepath.Join(p.cfg.DataDir, setupTokenFile))
	if _, err := p.startSession(r.Context(), w, r); err != nil {
		p.log.Warn("сессия после настройки не создана", "error", err)
	}
	p.auditAs(r, pending.username, "setup.complete", pending.username, "ok", "")
	_ = p.st.AddEvent(r.Context(), "panel.configured", "info", "Панель настроена", "admin="+pending.username)
	writeJSON(w, http.StatusOK, map[string]any{
		"username":       pending.username,
		"recovery_codes": codes,
	})
}
