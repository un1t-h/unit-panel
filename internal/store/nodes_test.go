package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestNodeLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	if _, err := st.Node(ctx, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ожидалась ErrNotFound, получено %v", err)
	}

	node, err := st.CreateNode(ctx, NodeInput{
		Name:               "node-a",
		Address:            "203.0.113.10",
		SSHPort:            22,
		SSHUser:            "root",
		SSHAuth:            "key",
		SSHHostFingerprint: "SHA256:abc",
		Roles:              []string{RoleEntry},
	})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if node.Status != NodePending || len(node.Roles) != 1 || node.Roles[0] != RoleEntry {
		t.Fatalf("неожиданное состояние узла: %+v", node)
	}
	if node.SSHSecret != nil && len(node.SSHSecret) != 0 {
		t.Fatal("секрет SSH не должен появляться сам")
	}

	// Дубликат имени запрещён.
	if _, err := st.CreateNode(ctx, NodeInput{
		Name: "node-a", Address: "203.0.113.11", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:abc", Roles: []string{RoleExit},
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("ожидалась ErrDuplicate, получено %v", err)
	}

	if err := st.UpdateNodeHello(ctx, node.ID, NodeHello{
		AgentVersion: "0.1.0", ProtocolVersion: 1, OSName: "Debian", Arch: "amd64",
		Kernel: "6.1", DockerVersion: "29.0", Resources: []byte(`{"cpu_count":2}`),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.Node(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != NodeOnline || got.AgentVersion != "0.1.0" || got.OSName != "Debian" {
		t.Fatalf("данные агента не сохранились: %+v", got)
	}

	if err := st.SetNodeSSHSecret(ctx, node.ID, []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	got, _ = st.Node(ctx, node.ID)
	if len(got.SSHSecret) != 3 {
		t.Fatal("секрет SSH не сохранился")
	}
	if err := st.SetNodeSSHSecret(ctx, node.ID, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = st.Node(ctx, node.ID)
	if len(got.SSHSecret) != 0 {
		t.Fatal("секрет SSH не стёрся")
	}

	if err := st.AddNodeMetric(ctx, node.ID, NodeMetric{CPUPercent: 12.5, MemUsed: 1, MemTotal: 2}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteNode(ctx, node.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Node(ctx, node.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("узел не удалён")
	}
}

func TestNodeTokens(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	node, err := st.CreateNode(ctx, NodeInput{
		Name: "n1", Address: "203.0.113.20", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:xyz", Roles: []string{RoleExit},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNodeToken(ctx, node.ID, "hash-1", time.Hour); err != nil {
		t.Fatal(err)
	}

	id, err := st.ConsumeNodeToken(ctx, "hash-1")
	if err != nil || id != node.ID {
		t.Fatalf("ConsumeNodeToken = %d, %v", id, err)
	}
	if _, err := st.ConsumeNodeToken(ctx, "hash-1"); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("ожидалась ErrTokenUsed, получено %v", err)
	}

	if err := st.CreateNodeToken(ctx, node.ID, "hash-2", -time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeNodeToken(ctx, "hash-2"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("ожидалась ErrTokenExpired, получено %v", err)
	}
	if _, err := st.ConsumeNodeToken(ctx, "нет-такого"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ожидалась ErrNotFound, получено %v", err)
	}
}

func TestCertRevocation(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	if revoked, err := st.IsCertRevoked(ctx, "aa"); err != nil || revoked {
		t.Fatalf("IsCertRevoked = %v, %v", revoked, err)
	}
	if err := st.RevokeCert(ctx, "aa", "тест"); err != nil {
		t.Fatal(err)
	}
	if revoked, _ := st.IsCertRevoked(ctx, "aa"); !revoked {
		t.Fatal("сертификат должен быть отозван")
	}
}

func TestValidRoles(t *testing.T) {
	if ValidRoles(nil) {
		t.Fatal("пустой набор ролей недопустим")
	}
	if !ValidRoles([]string{RoleEntry, RoleExit}) {
		t.Fatal("entry+exit допустимы")
	}
	if ValidRoles([]string{"entry", "unknown"}) {
		t.Fatal("неизвестная роль недопустима")
	}
}
