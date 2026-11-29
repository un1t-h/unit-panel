package store

import (
	"context"
	"errors"
	"testing"
)

func TestLinksAndChains(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	entry := seedNode(t, st)
	exit, err := st.CreateNode(ctx, NodeInput{
		Name: "n2", Address: "203.0.113.31", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:y", Roles: []string{RoleExit},
	})
	if err != nil {
		t.Fatal(err)
	}

	link, err := st.CreateLink(ctx, Link{
		Name: "h-b", EntryNodeID: entry.ID, ExitNodeID: exit.ID,
		Port: 443, Username: "link-1-2", Password: []byte("sealed"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if link.State != LinkPending {
		t.Fatalf("состояние %q", link.State)
	}
	if _, err := st.LinkByPair(ctx, entry.ID, exit.ID); err != nil {
		t.Fatalf("LinkByPair: %v", err)
	}
	// Повторное звено с тем же портом запрещено.
	if _, err := st.CreateLink(ctx, Link{
		Name: "dup", EntryNodeID: entry.ID, ExitNodeID: exit.ID,
		Port: 443, Username: "x",
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("ожидалась ErrDuplicate, получено %v", err)
	}

	if err := st.SetLinkState(ctx, link.ID, LinkActive); err != nil {
		t.Fatal(err)
	}
	byNode, err := st.LinksByNode(ctx, entry.ID)
	if err != nil || len(byNode) != 1 || byNode[0].State != LinkActive {
		t.Fatalf("LinksByNode: %+v, %v", byNode, err)
	}

	chain, err := st.CreateChain(ctx, Chain{
		Name: "main", EntryNodeID: entry.ID, ExitNodeID: exit.ID,
		Mode: ModeBlockedOnly, OnFailure: FailClosed, LinkIDs: []int64{link.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.LinkIDs) != 1 || chain.LinkIDs[0] != link.ID {
		t.Fatalf("звенья цепочки: %v", chain.LinkIDs)
	}

	chain.Mode = ModeRUDirect
	chain.OnFailure = FailOpen
	if err := st.UpdateChain(ctx, *chain); err != nil {
		t.Fatal(err)
	}
	got, err := st.Chain(ctx, chain.ID)
	if err != nil || got.Mode != ModeRUDirect || got.OnFailure != FailOpen {
		t.Fatalf("обновление цепочки: %+v, %v", got, err)
	}

	chains, err := st.Chains(ctx)
	if err != nil || len(chains) != 1 {
		t.Fatalf("Chains: %v, %v", chains, err)
	}

	// Удаление узла уносит звенья и цепочки.
	if err := st.DeleteNode(ctx, exit.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Link(ctx, link.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("звено должно удалиться вместе с узлом")
	}
	if _, err := st.Chain(ctx, chain.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("цепочка должна удалиться вместе с узлом")
	}
}

func TestPortInUse(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)

	busy, err := st.PortInUse(ctx, node.ID, 443, "tcp", 0)
	if err != nil || busy {
		t.Fatalf("свободный порт: %v, %v", busy, err)
	}
	svc, err := st.CreateService(ctx, Service{
		NodeID: node.ID, Type: ServiceTTServer, Name: "tt-server",
		Port: 443, Proto: "tcp", State: "desired",
	})
	if err != nil {
		t.Fatal(err)
	}
	if busy, _ := st.PortInUse(ctx, node.ID, 443, "tcp", 0); !busy {
		t.Fatal("порт должен считаться занятым")
	}
	if busy, _ := st.PortInUse(ctx, node.ID, 443, "tcp", svc.ID); busy {
		t.Fatal("сервис не должен конфликтовать сам с собой")
	}
	if busy, _ := st.PortInUse(ctx, node.ID, 443, "udp", 0); busy {
		t.Fatal("udp и tcp — разные порты")
	}
}
