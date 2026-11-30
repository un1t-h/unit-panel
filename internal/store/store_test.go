package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// Миграции обязаны идти по возрастанию: от порядка зависит результат.
func TestMigrationsOrdered(t *testing.T) {
	for i, m := range migrations {
		if m.version != i+1 {
			t.Fatalf("миграция #%d имеет версию %d, ожидалась %d", i, m.version, i+1)
		}
	}
}

func TestMigrations(t *testing.T) {
	st := newStore(t)
	v, err := st.MigrateVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v != SchemaVersion() {
		t.Fatalf("версия схемы %d, ожидалась %d", v, SchemaVersion())
	}

	// Повторное открытие не должно применять миграции заново.
	st2, err := Open(context.Background(), st.Path())
	if err != nil {
		t.Fatalf("повторное открытие: %v", err)
	}
	defer st2.Close()
	v2, err := st2.MigrateVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v2 != v {
		t.Fatalf("версия после повторного открытия %d, ожидалась %d", v2, v)
	}
}

func TestAdminLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	has, err := st.HasAdmin(ctx)
	if err != nil || has {
		t.Fatalf("HasAdmin = %v, %v", has, err)
	}
	if _, err := st.Admin(ctx); err == nil {
		t.Fatal("ожидалась ошибка при отсутствии администратора")
	}

	hashes := []string{"h1", "h2"}
	if err := st.CreateAdmin(ctx, "admin", "$argon2id$...", []byte("secret"), hashes); err != nil {
		t.Fatal(err)
	}
	admin, err := st.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if admin.Username != "admin" || admin.RecoveryCodesLeft != 2 {
		t.Fatalf("неверные данные администратора: %+v", admin)
	}
	if string(admin.TOTPSecret) != "secret" {
		t.Fatal("секрет не сохранился")
	}

	if err := st.UpdatePassword(ctx, "new-hash"); err != nil {
		t.Fatal(err)
	}
	admin, _ = st.Admin(ctx)
	if admin.PasswordHash != "new-hash" {
		t.Fatal("пароль не обновился")
	}

	ok, err := st.ConsumeRecoveryCode(ctx, "h1")
	if err != nil || !ok {
		t.Fatalf("ConsumeRecoveryCode = %v, %v", ok, err)
	}
	ok, err = st.ConsumeRecoveryCode(ctx, "h1")
	if err != nil || ok {
		t.Fatal("код не должен использоваться дважды")
	}
	left, err := st.RemainingRecoveryCodes(ctx)
	if err != nil || left != 1 {
		t.Fatalf("остаток кодов %d, %v", left, err)
	}

	if err := st.ReplaceRecoveryCodes(ctx, []string{"x", "y", "z"}); err != nil {
		t.Fatal(err)
	}
	admin, _ = st.Admin(ctx)
	if admin.RecoveryCodesLeft != 3 {
		t.Fatalf("после замены кодов осталось %d", admin.RecoveryCodesLeft)
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	sess := Session{
		ID: "s1", CSRF: "c1",
		CreatedAt: 1000, LastSeenAt: 1000, ExpiresAt: time.Now().Add(time.Hour).Unix(),
		IP: "127.0.0.1", UserAgent: "test",
	}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	got, err := st.SessionByID(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if got.CSRF != "c1" {
		t.Fatal("CSRF не сохранился")
	}

	if err := st.DeleteSession(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionByID(ctx, "s1"); err == nil {
		t.Fatal("сессия должна быть удалена")
	}

	// Просроченная сессия не выдаётся.
	expired := Session{
		ID: "s2", CSRF: "c2", CreatedAt: 1, LastSeenAt: 1,
		ExpiresAt: time.Now().Add(-time.Minute).Unix(),
	}
	if err := st.CreateSession(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionByID(ctx, "s2"); err == nil {
		t.Fatal("просроченная сессия не должна читаться")
	}
	if n, err := st.PurgeExpiredSessions(ctx); err != nil || n != 1 {
		t.Fatalf("PurgeExpiredSessions = %d, %v", n, err)
	}
}

func TestAuditEventsSettings(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	if err := st.AddAudit(ctx, AuditEntry{Actor: "admin", Action: "auth.login", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListAudit(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Action != "auth.login" {
		t.Fatalf("неожиданный журнал: %+v", list)
	}
	total, _ := st.CountAudit(ctx)
	if total != 1 {
		t.Fatalf("total = %d", total)
	}

	if err := st.AddEvent(ctx, "test", "info", "сообщение", ""); err != nil {
		t.Fatal(err)
	}
	events, err := st.ListEvents(ctx, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("события: %v, %v", events, err)
	}

	if _, ok, err := st.Setting(ctx, "missing"); err != nil || ok {
		t.Fatal("отсутствующая настройка должна давать ok=false")
	}
	if err := st.SetSetting(ctx, "access.listen", "127.0.0.1:8443"); err != nil {
		t.Fatal(err)
	}
	v, ok, err := st.Setting(ctx, "access.listen")
	if err != nil || !ok || v != "127.0.0.1:8443" {
		t.Fatalf("настройка не сохранилась: %q %v %v", v, ok, err)
	}
}

func TestLoginAttempts(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	if n, err := st.FailuresSince(ctx, "1.2.3.4", 0); err != nil || n != 0 {
		t.Fatalf("ожидалось 0: %d %v", n, err)
	}
	_ = st.RecordAttempt(ctx, "1.2.3.4", false)
	_ = st.RecordAttempt(ctx, "1.2.3.4", false)
	_ = st.RecordAttempt(ctx, "1.2.3.4", true)

	n, err := st.FailuresSince(ctx, "1.2.3.4", 0)
	if err != nil || n != 2 {
		t.Fatalf("неудачи = %d, %v", n, err)
	}
	at, err := st.LastFailureAt(ctx, "1.2.3.4")
	if err != nil || at == 0 {
		t.Fatalf("время последней неудачи = %d, %v", at, err)
	}
}
