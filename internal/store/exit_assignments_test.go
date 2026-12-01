package store

import (
	"context"
	"testing"
)

func TestChainLinksWeightsAndBalance(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	entry := seedNode(t, st)
	exit1, err := st.CreateNode(ctx, NodeInput{
		Name: "e1", Address: "203.0.113.41", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:a", Roles: []string{RoleExit},
	})
	if err != nil {
		t.Fatal(err)
	}
	exit2, err := st.CreateNode(ctx, NodeInput{
		Name: "e2", Address: "203.0.113.42", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:b", Roles: []string{RoleExit},
	})
	if err != nil {
		t.Fatal(err)
	}
	l1, err := st.CreateLink(ctx, Link{Name: "l1", EntryNodeID: entry.ID, ExitNodeID: exit1.ID, Port: 443, Username: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	l2, err := st.CreateLink(ctx, Link{Name: "l2", EntryNodeID: entry.ID, ExitNodeID: exit2.ID, Port: 443, Username: "u2"})
	if err != nil {
		t.Fatal(err)
	}

	chain, err := st.CreateChain(ctx, Chain{
		Name: "main", EntryNodeID: entry.ID, ExitNodeID: exit1.ID,
		Mode: ModeBlockedOnly, OnFailure: FailClosed, Balance: true,
		Links: []ChainLink{
			{LinkID: l1.ID, Weight: 3, Enabled: true},
			{LinkID: l2.ID, Weight: 1, Enabled: false},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !chain.Balance {
		t.Fatal("балансировка не сохранилась")
	}
	if len(chain.Links) != 2 || chain.Links[0].Weight != 3 || chain.Links[1].Enabled {
		t.Fatalf("звенья цепочки: %+v", chain.Links)
	}
	if len(chain.LinkIDs) != 1 || chain.LinkIDs[0] != l1.ID {
		t.Fatalf("в маршрутизацию должны попасть только включённые: %v", chain.LinkIDs)
	}

	if err := st.SetChainLinks(ctx, chain.ID, []ChainLink{
		{LinkID: l2.ID, Weight: 5, Enabled: true},
		{LinkID: l1.ID, Weight: 2, Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	chain, err = st.Chain(ctx, chain.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.LinkIDs) != 2 || chain.LinkIDs[0] != l2.ID || chain.LinkIDs[1] != l1.ID {
		t.Fatalf("порядок звеньев: %v", chain.LinkIDs)
	}
	if chain.Links[0].Weight != 5 || chain.Links[1].Weight != 2 {
		t.Fatalf("веса звеньев: %+v", chain.Links)
	}

	chain.Balance = false
	if err := st.UpdateChain(ctx, *chain); err != nil {
		t.Fatal(err)
	}
	got, err := st.Chain(ctx, chain.ID)
	if err != nil || got.Balance {
		t.Fatalf("балансировка должна выключиться: %+v, %v", got, err)
	}
}

func TestClientExitAndHealth(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)
	exit, err := st.CreateNode(ctx, NodeInput{
		Name: "x", Address: "203.0.113.50", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:x", Roles: []string{RoleExit},
	})
	if err != nil {
		t.Fatal(err)
	}
	link, err := st.CreateLink(ctx, Link{Name: "l", EntryNodeID: node.ID, ExitNodeID: exit.ID, Port: 443, Username: "u"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := st.CreateClient(ctx, "c", "")
	if err != nil {
		t.Fatal(err)
	}
	prof, err := st.CreateProfile(ctx, Profile{
		ClientID: client.ID, NodeID: node.ID, Address: "10.66.1.9",
		PublicKey: "pub", PrivateKey: []byte("k"),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := st.SetClientExit(ctx, ClientExit{ProfileID: prof.ID, LinkID: link.ID, Reason: "manual", Manual: true}); err != nil {
		t.Fatal(err)
	}
	got, err := st.ClientExit(ctx, prof.ID)
	if err != nil || got.LinkID != link.ID || !got.Manual {
		t.Fatalf("закрепление: %+v, %v", got, err)
	}
	byLink, err := st.ClientExitsByLink(ctx, link.ID)
	if err != nil || len(byLink) != 1 {
		t.Fatalf("по звену: %+v, %v", byLink, err)
	}
	if err := st.ClearClientExit(ctx, prof.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClientExit(ctx, prof.ID); err != ErrNotFound {
		t.Fatalf("закрепление должно исчезнуть: %v", err)
	}

	if err := st.UpsertExitHealth(ctx, ExitHealth{LinkID: link.ID, RTTMs: 12, DownloadKbps: 50000}); err != nil {
		t.Fatal(err)
	}
	h, err := st.ExitHealth(ctx, link.ID)
	if err != nil || h.RTTMs != 12 || h.DownloadKbps != 50000 {
		t.Fatalf("health: %+v, %v", h, err)
	}
	if err := st.UpsertExitHealth(ctx, ExitHealth{LinkID: link.ID, RTTMs: 30, Error: "timeout"}); err != nil {
		t.Fatal(err)
	}
	h, _ = st.ExitHealth(ctx, link.ID)
	if h.RTTMs != 30 || h.Error != "timeout" || h.DownloadKbps != 0 {
		t.Fatalf("health upsert: %+v", h)
	}
	all, err := st.ExitHealthAll(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("health all: %+v, %v", all, err)
	}
}

func TestExitSamples(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	node := seedNode(t, st)
	exit, _ := st.CreateNode(ctx, NodeInput{
		Name: "s", Address: "203.0.113.60", SSHPort: 22, SSHUser: "root",
		SSHAuth: "key", SSHHostFingerprint: "SHA256:s", Roles: []string{RoleExit},
	})
	link, _ := st.CreateLink(ctx, Link{Name: "l", EntryNodeID: node.ID, ExitNodeID: exit.ID, Port: 443, Username: "u"})
	if err := st.AddExitSample(ctx, ExitSample{LinkID: link.ID, At: 100, RTTMs: 10, DownloadKbps: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddExitSample(ctx, ExitSample{LinkID: link.ID, At: 200, RTTMs: 20, DownloadKbps: 2000}); err != nil {
		t.Fatal(err)
	}
	all, err := st.ExitSamples(ctx, 0, 300)
	if err != nil || len(all) != 2 {
		t.Fatalf("история: %+v, %v", all, err)
	}
	if err := st.PurgeExitSamples(ctx, 150); err != nil {
		t.Fatal(err)
	}
	all, _ = st.ExitSamples(ctx, 0, 300)
	if len(all) != 1 || all[0].At != 200 {
		t.Fatalf("после очистки: %+v", all)
	}
}
