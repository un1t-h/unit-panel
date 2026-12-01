package panel

import (
	"testing"
	"time"

	"vpnpanel/internal/store"
)

func TestExitCapacity(t *testing.T) {
	if got := exitCapacity(2, nil); got != 20000 {
		t.Fatalf("без health ожидалась базовая ёмкость, получено %v", got)
	}
	down := &store.ExitHealth{CheckedAt: time.Now().Unix(), Error: "timeout"}
	if got := exitCapacity(1, down); got != 0 {
		t.Fatalf("упавший выход должен иметь нулевую ёмкость: %v", got)
	}
	stale := &store.ExitHealth{CheckedAt: time.Now().Add(-exitHealthTTL - time.Minute).Unix()}
	if got := exitCapacity(1, stale); got != 0 {
		t.Fatalf("устаревшая проверка должна обнулять ёмкость: %v", got)
	}
	fast := &store.ExitHealth{CheckedAt: time.Now().Unix(), DownloadKbps: 50000}
	slow := &store.ExitHealth{CheckedAt: time.Now().Unix(), DownloadKbps: 5000}
	if exitCapacity(1, fast) <= exitCapacity(1, slow) {
		t.Fatal("быстрый выход должен иметь большую ёмкость")
	}
	loaded := &store.ExitHealth{CheckedAt: time.Now().Unix(), DownloadKbps: 50000, CPUPercent: 95, Load1: 8}
	if exitCapacity(1, loaded) >= exitCapacity(1, fast) {
		t.Fatal("загруженный выход должен иметь меньшую ёмкость")
	}
}

func TestPickExitLeastLoaded(t *testing.T) {
	cands := []exitCandidate{
		{link: store.Link{ID: 1}, capacity: 10000},
		{link: store.Link{ID: 2}, capacity: 10000},
	}
	counts := map[int64]int{1: 3}
	best := pickExit(cands, counts)
	if best == nil || best.link.ID != 2 {
		t.Fatalf("ожидался второй выход, получено %+v", best)
	}
	if pickExit([]exitCandidate{{link: store.Link{ID: 1}, capacity: 0}}, nil) != nil {
		t.Fatal("выход без ёмкости выбирать нельзя")
	}
}
