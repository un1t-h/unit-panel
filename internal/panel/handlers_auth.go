package panel

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"vpnpanel/internal/auth"
	"vpnpanel/internal/secret"
)

// withAuthSlot ограничивает число одновременных Argon2-операций. Один login
// занимает ~64 МиБ; без лимита пачка параллельных запросов кладёт панель.
func (p *Panel) withAuthSlot(ctx context.Context) (func(), error) {
	select {
	case p.authSem <- struct{}{}:
		return func() { <-p.authSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *Panel) verifyPassword(ctx context.Context, password, hash string) (bool, error) {
	release, err := p.withAuthSlot(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	return auth.VerifyPassword(password, hash)
}

func (p *Panel) hashPassword(ctx context.Context, password string) (string, error) {
	release, err := p.withAuthSlot(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	return auth.HashPassword(password)
}

type loginRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
}

func (p *Panel) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := p.clientIP(r)
	if ok, wait := p.limiter.Allow(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "rate_limited",
			"слишком много попыток, повторите через "+humanDuration(wait))
		return
	}

	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}

	admin, err := p.st.Admin(r.Context())
	if err != nil {
		if errors.Is(err, errNotFound) {
			writeErr(w, http.StatusConflict, "setup_required", "панель ещё не настроена")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", "ошибка чтения администратора")
		return
	}

	okUser := constantTimeEqual(req.Username, admin.Username)
	okPass, verr := p.verifyPassword(r.Context(), req.Password, admin.PasswordHash)
	if verr != nil {
		p.log.Error("хэш пароля повреждён", "error", verr)
	}
	if !okUser || !okPass {
		p.failLogin(r, ip, "неверный логин или пароль")
		writeErr(w, http.StatusUnauthorized, "invalid_credentials", "неверный логин, пароль или код")
		return
	}

	totpSecret, err := p.totpBox.Open(admin.TOTPSecret)
	if err != nil {
		p.log.Error("секрет TOTP не расшифровывается", "error", err)
		writeErr(w, http.StatusInternalServerError, "internal", "ошибка проверки второго фактора")
		return
	}

	secondOK := false
	switch {
	case req.RecoveryCode != "":
		hash := secret.HashToken(auth.NormalizeRecoveryCode(req.RecoveryCode))
		used, err := p.st.ConsumeRecoveryCode(r.Context(), hash)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "ошибка проверки кода восстановления")
			return
		}
		secondOK = used
		if used {
			_ = p.st.AddEvent(r.Context(), "auth.recovery_code_used", "warning",
				"Использован код восстановления", "ip="+ip)
		}
	case req.Code != "":
		secondOK = auth.VerifyTOTP(string(totpSecret), req.Code, p.now(), 1)
		if secondOK {
			// Защита от повторного использования кода в пределах окна.
			step := p.now().Unix() / 30
			if last, ok, _ := p.st.Setting(r.Context(), "auth.totp_last_step"); ok {
				if prev, err := strconv.ParseInt(last, 10, 64); err == nil && step <= prev {
					p.log.Warn("попытка повторного использования кода TOTP", "ip", ip)
					secondOK = false
				}
			}
			if secondOK {
				_ = p.st.SetSetting(r.Context(), "auth.totp_last_step", strconv.FormatInt(step, 10))
			}
		}
	}
	if !secondOK {
		p.failLogin(r, ip, "неверный второй фактор")
		writeErr(w, http.StatusUnauthorized, "invalid_credentials", "неверный логин, пароль или код")
		return
	}

	p.limiter.Success(ip)
	sess, err := p.startSession(r.Context(), w, r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать сессию")
		return
	}
	_ = p.st.RecordAttempt(r.Context(), ip, true)
	p.audit(r, "auth.login", admin.Username, "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"username": admin.Username,
		"csrf":     sess.CSRF,
	})
}

func (p *Panel) failLogin(r *http.Request, ip, reason string) {
	p.limiter.Fail(ip)
	_ = p.st.RecordAttempt(r.Context(), ip, false)
	p.audit(r, "auth.login", "admin", "fail", reason)
}

func (p *Panel) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess := p.session(r); sess != nil {
		_ = p.st.DeleteSession(r.Context(), sess.ID)
	}
	p.clearSessionCookie(w)
	p.audit(r, "auth.logout", "", "ok", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := p.session(r)
	admin, err := p.st.Admin(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "ошибка чтения администратора")
		return
	}
	left, _ := p.st.RemainingRecoveryCodes(r.Context())
	answer := map[string]any{
		"username":            admin.Username,
		"csrf":                sess.CSRF,
		"totp_enabled":        len(admin.TOTPSecret) > 0,
		"recovery_codes_left": left,
		"session_expires_at":  time.Unix(sess.ExpiresAt, 0).UTC().Format(time.RFC3339),
		"account_updated_at":  time.Unix(admin.UpdatedAt, 0).UTC().Format(time.RFC3339),
	}
	writeJSON(w, http.StatusOK, answer)
}

type passwordChangeRequest struct {
	Current string `json:"current_password"`
	New     string `json:"new_password"`
}

func (p *Panel) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	var req passwordChangeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	admin, err := p.st.Admin(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "ошибка чтения администратора")
		return
	}
	ok, err := p.verifyPassword(r.Context(), req.Current, admin.PasswordHash)
	if err != nil || !ok {
		p.audit(r, "auth.password_change", admin.Username, "fail", "неверный текущий пароль")
		writeErr(w, http.StatusForbidden, "invalid_password", "текущий пароль неверен")
		return
	}
	if err := auth.CheckPasswordPolicy(req.New, admin.Username); err != nil {
		writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	hash, err := p.hashPassword(r.Context(), req.New)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось хэшировать пароль")
		return
	}
	if err := p.st.UpdatePassword(r.Context(), hash); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить пароль")
		return
	}
	sess := p.session(r)
	if n, err := p.st.DeleteOtherSessions(r.Context(), sess.ID); err == nil && n > 0 {
		p.log.Info("закрыты прочие сессии после смены пароля", "count", n)
	}
	p.audit(r, "auth.password_change", admin.Username, "ok", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleSessionsList(w http.ResponseWriter, r *http.Request) {
	cur := p.session(r)
	list, err := p.st.ListSessions(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать сессии")
		return
	}
	type item struct {
		ID        string `json:"id"`
		CreatedAt string `json:"created_at"`
		LastSeen  string `json:"last_seen_at"`
		ExpiresAt string `json:"expires_at"`
		IP        string `json:"ip"`
		UserAgent string `json:"user_agent"`
		Current   bool   `json:"current"`
	}
	out := make([]item, 0, len(list))
	for _, s := range list {
		out = append(out, item{
			ID:        s.ID,
			CreatedAt: time.Unix(s.CreatedAt, 0).UTC().Format(time.RFC3339),
			LastSeen:  time.Unix(s.LastSeenAt, 0).UTC().Format(time.RFC3339),
			ExpiresAt: time.Unix(s.ExpiresAt, 0).UTC().Format(time.RFC3339),
			IP:        s.IP,
			UserAgent: s.UserAgent,
			Current:   cur != nil && cur.ID == s.ID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (p *Panel) handleSessionDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cur := p.session(r)
	if cur != nil && id == cur.ID {
		writeErr(w, http.StatusBadRequest, "current_session", "нельзя завершить текущую сессию этим действием")
		return
	}
	if err := p.st.DeleteSession(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось завершить сессию")
		return
	}
	p.audit(r, "auth.session_revoke", id, "ok", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleSessionsRevokeOthers(w http.ResponseWriter, r *http.Request) {
	cur := p.session(r)
	n, err := p.st.DeleteOtherSessions(r.Context(), cur.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось завершить сессии")
		return
	}
	p.audit(r, "auth.session_revoke_others", "", "ok", "закрыто="+strconv.FormatInt(n, 10))
	writeJSON(w, http.StatusOK, map[string]any{"revoked": n})
}

type totpRotateRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (p *Panel) handleTOTPRotate(w http.ResponseWriter, r *http.Request) {
	var req totpRotateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	admin, err := p.st.Admin(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "ошибка чтения администратора")
		return
	}
	ok, err := p.verifyPassword(r.Context(), req.Password, admin.PasswordHash)
	if err != nil || !ok {
		p.audit(r, "auth.totp_rotate", admin.Username, "fail", "неверный пароль")
		writeErr(w, http.StatusForbidden, "invalid_password", "пароль неверен")
		return
	}
	current, err := p.totpBox.Open(admin.TOTPSecret)
	if err != nil || !auth.VerifyTOTP(string(current), req.Code, p.now(), 1) {
		p.audit(r, "auth.totp_rotate", admin.Username, "fail", "неверный код")
		writeErr(w, http.StatusForbidden, "invalid_code", "текущий код неверен")
		return
	}
	secretText, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать секрет")
		return
	}
	encrypted, err := p.totpBox.Seal([]byte(secretText))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить секрет")
		return
	}
	codes, hashes, err := newRecoveryCodes(10)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать коды восстановления")
		return
	}
	if err := p.st.UpdateTOTPAndRecovery(r.Context(), encrypted, hashes); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить второй фактор")
		return
	}
	if sess := p.session(r); sess != nil {
		_, _ = p.st.DeleteOtherSessions(r.Context(), sess.ID)
	}
	p.audit(r, "auth.totp_rotate", admin.Username, "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"totp_secret":    secretText,
		"otpauth_url":    auth.TOTPURL("VPN Panel", admin.Username, secretText),
		"recovery_codes": codes,
	})
}

// newRecoveryCodes возвращает коды для показа и их хэши для хранения.
func newRecoveryCodes(n int) ([]string, []string, error) {
	codes, err := auth.RecoveryCodes(n)
	if err != nil {
		return nil, nil, err
	}
	hashes := make([]string, 0, len(codes))
	for _, c := range codes {
		hashes = append(hashes, secret.HashToken(auth.NormalizeRecoveryCode(c)))
	}
	return codes, hashes, nil
}

func humanDuration(d time.Duration) string {
	if d < time.Minute {
		return strconv.Itoa(int(d.Seconds())+1) + " с"
	}
	return strconv.Itoa(int(d.Minutes())+1) + " мин"
}
