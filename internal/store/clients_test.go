package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func seedNode(t *testing.T, st *Store) *Node {
	t.Helper()
	node, err := st.CreateNode(context.Background(), NodeInput{
		Name: "n1", Address: "203.0.113.30", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:x", Roles: []string{RoleEntry},
	})
	if err != nil {
		t.Fatal(err)
	}
	return node
}

func TestProfilesEnabledFilter(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)

	enabled, err := st.CreateClient(ctx, "on", "")
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := st.CreateClient(ctx, "off", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetClientEnabled(ctx, disabled.ID, false); err != nil {
		t.Fatal(err)
	}

	for _, c := range []*Client{enabled, disabled} {
		if _, err := st.CreateProfile(ctx, Profile{
			ClientID: c.ID, NodeID: node.ID, Address: "10.66.1." + itoa(int(c.ID)+1),
			PublicKey: "pk-" + c.Name, PrivateKey: []byte("k"), Obfuscation: "compat",
		}); err != nil {
			t.Fatal(err)
		}
	}

	all, err := st.ActiveProfilesByNode(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("активных профилей узла %d, ожидалось 2", len(all))
	}

	onlyEnabled, err := st.ActiveProfilesByNodeEnabled(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyEnabled) != 1 {
		t.Fatalf("профилей включённых клиентов %d, ожидался 1", len(onlyEnabled))
	}
	if onlyEnabled[0].PublicKey != "pk-on" {
		t.Fatalf("вернулся профиль отключённого клиента: %+v", onlyEnabled[0])
	}

	// После включения — снова два.
	if err := st.SetClientEnabled(ctx, disabled.ID, true); err != nil {
		t.Fatal(err)
	}
	onlyEnabled, _ = st.ActiveProfilesByNodeEnabled(ctx, node.ID)
	if len(onlyEnabled) != 2 {
		t.Fatalf("после включения профилей %d, ожидалось 2", len(onlyEnabled))
	}

	// Отозванный профиль не попадает ни в один список.
	if err := st.RevokeProfile(ctx, onlyEnabled[0].ID); err != nil {
		t.Fatal(err)
	}
	onlyEnabled, _ = st.ActiveProfilesByNodeEnabled(ctx, node.ID)
	if len(onlyEnabled) != 1 {
		t.Fatalf("отозванный профиль должен исчезнуть, осталось %d", len(onlyEnabled))
	}
}

func TestMultipleProfilesPerClient(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)
	client, err := st.CreateClient(ctx, "family", "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := st.CreateProfile(ctx, Profile{
		ClientID: client.ID, NodeID: node.ID, Label: "телефон",
		Address: "10.66.1.2", PublicKey: "phone", PrivateKey: []byte("k1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.CreateProfile(ctx, Profile{
		ClientID: client.ID, NodeID: node.ID, Label: "ноутбук",
		Address: "10.66.1.3", PublicKey: "laptop", PrivateKey: []byte("k2"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Label != "телефон" || second.Label != "ноутбук" {
		t.Fatalf("метки профилей: %q, %q", first.Label, second.Label)
	}
	profiles, err := st.ProfilesByClient(ctx, client.ID)
	if err != nil || len(profiles) != 2 {
		t.Fatalf("профилей %d, %v", len(profiles), err)
	}
	if err := st.DeleteProfile(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	profiles, _ = st.ProfilesByClient(ctx, client.ID)
	if len(profiles) != 1 || profiles[0].ID != first.ID {
		t.Fatalf("после удаления осталось %+v", profiles)
	}
}

func TestNextProfileAddress(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)

	addr, err := st.NextProfileAddress(ctx, node.ID, "10.66.1.0/24")
	if err != nil || addr != "10.66.1.2" {
		t.Fatalf("первый адрес %q, %v", addr, err)
	}
	client, _ := st.CreateClient(ctx, "c1", "")
	if _, err := st.CreateProfile(ctx, Profile{
		ClientID: client.ID, NodeID: node.ID, Address: addr, PublicKey: "k1",
		PrivateKey: []byte("x"), Obfuscation: "compat",
	}); err != nil {
		t.Fatal(err)
	}
	next, err := st.NextProfileAddress(ctx, node.ID, "10.66.1.0/24")
	if err != nil || next != "10.66.1.3" {
		t.Fatalf("следующий адрес %q, %v", next, err)
	}
}

func TestShareLinks(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)
	client, _ := st.CreateClient(ctx, "c", "")
	prof, err := st.CreateProfile(ctx, Profile{
		ClientID: client.ID, NodeID: node.ID, Address: "10.66.1.2", PublicKey: "k",
		PrivateKey: []byte("x"), Obfuscation: "compat",
	})
	if err != nil {
		t.Fatal(err)
	}

	link := ShareLink{TokenHash: "h", ProfileID: prof.ID, CreatedAt: time.Now().Unix(),
		ExpiresAt: time.Now().Add(time.Hour).Unix(), MaxUses: 1}
	if err := st.CreateShareLink(ctx, link); err != nil {
		t.Fatal(err)
	}

	used, err := st.UseShareLink(ctx, "h")
	if err != nil || used.ProfileID != prof.ID {
		t.Fatalf("первое использование: %+v, %v", used, err)
	}
	if _, err := st.UseShareLink(ctx, "h"); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("второе использование должно быть запрещено, получено %v", err)
	}

	expired := ShareLink{TokenHash: "e", ProfileID: prof.ID, CreatedAt: 1,
		ExpiresAt: time.Now().Add(-time.Minute).Unix(), MaxUses: 0}
	_ = st.CreateShareLink(ctx, expired)
	if _, err := st.UseShareLink(ctx, "e"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("просроченная ссылка должна отклоняться, получено %v", err)
	}
	if _, err := st.UseShareLink(ctx, "нет"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("неизвестная ссылка: %v", err)
	}
}

func TestRevisionsAndStats(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)

	n, err := st.NextRevisionNumber(ctx, node.ID)
	if err != nil || n != 1 {
		t.Fatalf("первая ревизия %d, %v", n, err)
	}
	rev, err := st.CreateRevision(ctx, node.ID, n, "sum", []byte(`{"revision":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRevision(ctx, rev.ID, "applied", ""); err != nil {
		t.Fatal(err)
	}
	last, err := st.LastRevision(ctx, node.ID)
	if err != nil || last.Number != 1 || last.Status != "applied" {
		t.Fatalf("последняя ревизия %+v, %v", last, err)
	}
	if n2, _ := st.NextRevisionNumber(ctx, node.ID); n2 != 2 {
		t.Fatalf("следующая ревизия %d", n2)
	}

	client, _ := st.CreateClient(ctx, "c", "")
	prof, _ := st.CreateProfile(ctx, Profile{
		ClientID: client.ID, NodeID: node.ID, Address: "10.66.1.2", PublicKey: "k",
		PrivateKey: []byte("x"), Obfuscation: "compat",
	})
	if err := st.AddClientStat(ctx, ClientStat{ProfileID: prof.ID, RxBytes: 10, TxBytes: 20, HandshakeAt: 5}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddClientStat(ctx, ClientStat{ProfileID: prof.ID, RxBytes: 100, TxBytes: 200, HandshakeAt: 7}); err != nil {
		t.Fatal(err)
	}
	stats, err := st.LatestClientStats(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := stats[prof.ID]; got.RxBytes != 100 || got.TxBytes != 200 {
		t.Fatalf("берётся не последний срез: %+v", got)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}
