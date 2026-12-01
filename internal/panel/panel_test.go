package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"vpnpanel/internal/auth"
	"vpnpanel/internal/config"
)

type testEnv struct {
	panel  *Panel
	server *httptest.Server
	client *http.Client
	token  string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	cfg := config.Config{
		DataDir: t.TempDir(),
		Listen:  "127.0.0.1:8443",
		TLS:     config.TLSOff,
		Mode:    config.ModeSeparate,
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := New(ctx, cfg, log)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	if err := p.ensureSetupToken(ctx); err != nil {
		t.Fatalf("ensureSetupToken: %v", err)
	}
	token, err := p.SetupToken()
	if err != nil {
		t.Fatalf("SetupToken: %v", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.handler())
	t.Cleanup(srv.Close)

	return &testEnv{
		panel:  p,
		server: srv,
		client: &http.Client{Jar: jar, Timeout: 10 * time.Second},
		token:  token,
	}
}

type response struct {
	status int
	body   map[string]any
	raw    []byte
}

func (e *testEnv) do(t *testing.T, method, path string, body any, csrf string) response {
	t.Helper()
	var buf io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		buf = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.server.URL+path, buf)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := response{status: res.StatusCode, raw: raw}
	out.body = map[string]any{}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

// setupAdmin проходит мастер первичной настройки и возвращает CSRF текущей сессии.
func (e *testEnv) setupAdmin(t *testing.T, username, password string) string {
	t.Helper()

	status := e.do(t, http.MethodGet, "/api/setup/status", nil, "")
	if status.status != http.StatusOK {
		t.Fatalf("status: %d", status.status)
	}
	if needs, _ := status.body["needs_setup"].(bool); !needs {
		t.Fatal("панель должна требовать настройку")
	}

	begin := e.do(t, http.MethodPost, "/api/setup/begin", map[string]string{
		"token": e.token, "username": username, "password": password,
	}, "")
	if begin.status != http.StatusOK {
		t.Fatalf("begin: %d %s", begin.status, begin.raw)
	}
	secretText, _ := begin.body["totp_secret"].(string)
	if secretText == "" {
		t.Fatal("нет секрета TOTP")
	}
	if url, _ := begin.body["otpauth_url"].(string); url == "" {
		t.Fatal("нет otpauth-ссылки")
	}

	code, err := auth.TOTP(secretText, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	complete := e.do(t, http.MethodPost, "/api/setup/complete", map[string]string{
		"token": e.token, "code": code,
	}, "")
	if complete.status != http.StatusOK {
		t.Fatalf("complete: %d %s", complete.status, complete.raw)
	}
	codes, _ := complete.body["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("ожидалось 10 кодов восстановления, получено %d", len(codes))
	}

	me := e.do(t, http.MethodGet, "/api/me", nil, "")
	if me.status != http.StatusOK {
		t.Fatalf("me: %d %s", me.status, me.raw)
	}
	csrf, _ := me.body["csrf"].(string)
	if csrf == "" {
		t.Fatal("нет CSRF-токена")
	}
	return csrf
}

func TestHealthAndAuthRequired(t *testing.T) {
	e := newTestEnv(t)

	h := e.do(t, http.MethodGet, "/api/health", nil, "")
	if h.status != http.StatusOK || h.body["status"] != "ok" {
		t.Fatalf("health: %d %s", h.status, h.raw)
	}

	ui, err := e.client.Get(e.server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer ui.Body.Close()
	page, _ := io.ReadAll(ui.Body)
	if ui.StatusCode != http.StatusOK {
		t.Fatalf("UI: %d", ui.StatusCode)
	}
	if !bytes.Contains(bytes.ToLower(page), []byte("<html")) {
		t.Fatalf("UI не похож на HTML: %q", string(page[:min(len(page), 80)]))
	}

	for _, path := range []string{"/api/me", "/api/system", "/api/audit"} {
		if r := e.do(t, http.MethodGet, path, nil, ""); r.status != http.StatusUnauthorized {
			t.Errorf("%s без сессии: %d", path, r.status)
		}
	}
}

func TestSetupRejectsBadToken(t *testing.T) {
	e := newTestEnv(t)
	r := e.do(t, http.MethodPost, "/api/setup/begin", map[string]string{
		"token": "неверно", "username": "admin", "password": "ПримерПароля2026",
	}, "")
	if r.status != http.StatusForbidden {
		t.Fatalf("ожидался 403, получен %d", r.status)
	}
}

func TestSetupRejectsWeakPassword(t *testing.T) {
	e := newTestEnv(t)
	r := e.do(t, http.MethodPost, "/api/setup/begin", map[string]string{
		"token": e.token, "username": "admin", "password": "слабый",
	}, "")
	if r.status != http.StatusBadRequest {
		t.Fatalf("ожидался 400, получен %d", r.status)
	}
}

func TestSetupLoginAndCSRF(t *testing.T) {
	e := newTestEnv(t)
	const password = "ПримерПароля2026"
	csrf := e.setupAdmin(t, "admin", password)

	// Настройка завершена — повторный запуск запрещён.
	if r := e.do(t, http.MethodPost, "/api/setup/begin", map[string]string{
		"token": e.token, "username": "admin", "password": password,
	}, ""); r.status != http.StatusConflict {
		t.Fatalf("повторная настройка: %d", r.status)
	}

	// CSRF обязателен для изменяющих запросов.
	if r := e.do(t, http.MethodPost, "/api/logout", nil, ""); r.status != http.StatusForbidden {
		t.Fatalf("logout без CSRF: %d", r.status)
	}
	if r := e.do(t, http.MethodPost, "/api/logout", nil, "неверный"); r.status != http.StatusForbidden {
		t.Fatalf("logout с неверным CSRF: %d", r.status)
	}

	// Смена пароля и повторный вход с новым паролем.
	change := e.do(t, http.MethodPost, "/api/me/password", map[string]string{
		"current_password": password,
		"new_password":     "НовыйПароль2027",
	}, csrf)
	if change.status != http.StatusOK {
		t.Fatalf("смена пароля: %d %s", change.status, change.raw)
	}

	logout := e.do(t, http.MethodPost, "/api/logout", nil, csrf)
	if logout.status != http.StatusOK {
		t.Fatalf("logout: %d %s", logout.status, logout.raw)
	}
	if r := e.do(t, http.MethodGet, "/api/me", nil, ""); r.status != http.StatusUnauthorized {
		t.Fatal("после выхода сессия должна быть недействительна")
	}

	admin, err := e.panel.st.Admin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	secret, err := e.panel.totpBox.Open(admin.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.TOTP(string(secret), time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Старый пароль больше не работает.
	bad := e.do(t, http.MethodPost, "/api/login", map[string]string{
		"username": "admin", "password": password, "code": code,
	}, "")
	if bad.status != http.StatusUnauthorized {
		t.Fatalf("вход со старым паролем: %d", bad.status)
	}

	login := e.do(t, http.MethodPost, "/api/login", map[string]string{
		"username": "admin", "password": "НовыйПароль2027", "code": code,
	}, "")
	if login.status != http.StatusOK {
		t.Fatalf("вход: %d %s", login.status, login.raw)
	}
	fresh, _ := login.body["csrf"].(string)
	if fresh == "" {
		t.Fatal("вход не вернул CSRF")
	}
	if me := e.do(t, http.MethodGet, "/api/me", nil, ""); me.status != http.StatusOK {
		t.Fatalf("me после входа: %d", me.status)
	}
}

func TestLoginWrongSecondFactor(t *testing.T) {
	e := newTestEnv(t)
	const password = "ПримерПароля2026"
	e.setupAdmin(t, "admin", password)

	r := e.do(t, http.MethodPost, "/api/login", map[string]string{
		"username": "admin", "password": password, "code": "000000",
	}, "")
	if r.status != http.StatusUnauthorized {
		t.Fatalf("неверный код: %d", r.status)
	}
}

func TestRecoveryCodeLogin(t *testing.T) {
	e := newTestEnv(t)
	const password = "ПримерПароля2026"
	e.setupAdmin(t, "admin", password)

	// Забираем код восстановления из журнала невозможно — поэтому создаём новый набор.
	codes, hashes, err := newRecoveryCodes(3)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.panel.st.ReplaceRecoveryCodes(context.Background(), hashes); err != nil {
		t.Fatal(err)
	}

	login := e.do(t, http.MethodPost, "/api/login", map[string]string{
		"username": "admin", "password": password, "recovery_code": codes[0],
	}, "")
	if login.status != http.StatusOK {
		t.Fatalf("вход по коду восстановления: %d %s", login.status, login.raw)
	}

	// Повторное использование того же кода запрещено.
	again := e.do(t, http.MethodPost, "/api/login", map[string]string{
		"username": "admin", "password": password, "recovery_code": codes[0],
	}, "")
	if again.status != http.StatusUnauthorized {
		t.Fatalf("повторный вход по тому же коду: %d", again.status)
	}
}

func TestAuthSlotLimit(t *testing.T) {
	e := newTestEnv(t)
	release1, err := e.panel.withAuthSlot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release2, err := e.panel.withAuthSlot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.panel.withAuthSlot(ctx); err == nil {
		t.Fatal("третий слот не должен выдаваться, а отменённый контекст должен вернуть ошибку")
	}
	release1()
	release2()
	release3, err := e.panel.withAuthSlot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release3()
}
