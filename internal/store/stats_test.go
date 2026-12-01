package store

import (
	"context"
	"testing"
	"time"
)

func TestTrafficRollupAndTop(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	base := TruncateBucket(time.Now(), StepHour)
	if got := TruncateBucket(time.Unix(base+125, 0), StepMinute); got != base+120 {
		t.Fatalf("TruncateBucket minute: %d", got)
	}

	// Две минуты одного часа у клиента 1, одна минута у клиента 2.
	for i, v := range []struct {
		ref, minute int64
		rx, tx      int64
	}{
		{1, 0, 100, 200},
		{1, 1, 50, 25},
		{2, 0, 10, 10},
	} {
		if err := st.AddTraffic(ctx, StepMinute, ScopeClient, v.ref, base+v.minute*60, v.rx, v.tx); err != nil {
			t.Fatalf("AddTraffic %d: %v", i, err)
		}
	}

	points, ids, err := st.TopTraffic(ctx, StepMinute, ScopeClient, base, base+3600, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != 1 {
		t.Fatalf("топ должен начинаться с клиента 1: %v", ids)
	}
	if points[0].RxBytes != 150 || points[0].TxBytes != 225 {
		t.Fatalf("сумма по клиенту 1 неверна: %+v", points[0])
	}

	// Свёртка в часы.
	if err := st.RollupTraffic(ctx, base, base+3600); err != nil {
		t.Fatal(err)
	}
	rx, tx, err := st.TrafficTotal(ctx, StepHour, ScopeClient, 1, base, base+3600)
	if err != nil {
		t.Fatal(err)
	}
	if rx != 150 || tx != 225 {
		t.Fatalf("часовой агрегат неверен: rx=%d tx=%d", rx, tx)
	}

	// Повторная свёртка не удваивает значения.
	if err := st.RollupTraffic(ctx, base, base+3600); err != nil {
		t.Fatal(err)
	}
	if rx2, _, _ := st.TrafficTotal(ctx, StepHour, ScopeClient, 1, base, base+3600); rx2 != 150 {
		t.Fatalf("повторная свёртка удвоила трафик: %d", rx2)
	}

	// Сутки собираются из часов.
	if err := st.RollupTraffic(ctx, base-3600, base+7200); err != nil {
		t.Fatal(err)
	}
	if rxDay, _, _ := st.TrafficTotal(ctx, StepDay, ScopeClient, 1, 0, time.Now().Unix()+86400); rxDay != 150 {
		t.Fatalf("суточный агрегат неверен: %d", rxDay)
	}

	series, err := st.TrafficSeries(ctx, StepMinute, ScopeClient, []int64{1}, base, base+3600)
	if err != nil {
		t.Fatal(err)
	}
	if len(series[1]) != 2 {
		t.Fatalf("ожидалось две минуты, получено %d", len(series[1]))
	}
}

func TestTrafficCounters(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)

	if err := st.SaveCounter(ctx, ScopeClient, 7, 100, 200); err != nil {
		t.Fatal(err)
	}
	counters, err := st.Counters(ctx, ScopeClient)
	if err != nil {
		t.Fatal(err)
	}
	if c := counters[7]; c.Rx != 100 || c.Tx != 200 {
		t.Fatalf("счётчик не сохранён: %+v", c)
	}
	// Обновление, а не дубль.
	if err := st.SaveCounter(ctx, ScopeClient, 7, 300, 400); err != nil {
		t.Fatal(err)
	}
	counters, _ = st.Counters(ctx, ScopeClient)
	if c := counters[7]; c.Rx != 300 || c.Tx != 400 {
		t.Fatalf("счётчик не обновился: %+v", c)
	}
}

func TestTrafficPrune(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	old := time.Now().Add(-10 * 24 * time.Hour).Unix()
	_ = st.AddTraffic(ctx, StepMinute, ScopeNode, 1, old, 10, 10)
	_ = st.AddTraffic(ctx, StepMinute, ScopeNode, 1, time.Now().Unix(), 5, 5)
	if err := st.PruneTraffic(ctx, time.Now().Add(-7*24*time.Hour).Unix(), 0); err != nil {
		t.Fatal(err)
	}
	series, _ := st.TrafficSeries(ctx, StepMinute, ScopeNode, nil, 0, time.Now().Unix()+60)
	if len(series[1]) != 1 {
		t.Fatalf("старая точка должна удалиться, осталось %d", len(series[1]))
	}
}

func TestRollupTrafficKeepsFullBuckets(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	base := TruncateBucket(time.Now(), StepHour)
	for i := int64(0); i < 60; i++ {
		if err := st.AddTraffic(ctx, StepMinute, ScopeClient, 1, base+i*60, 1, 1); err != nil {
			t.Fatal(err)
		}
	}

	// Окно в последние 10 минут не должно оставить в часе только 10 минут.
	if err := st.RollupTraffic(ctx, base+50*60, base+59*60+59); err != nil {
		t.Fatal(err)
	}
	rx, _, err := st.TrafficTotal(ctx, StepHour, ScopeClient, 1, base, base+3599)
	if err != nil {
		t.Fatal(err)
	}
	if rx != 60 {
		t.Fatalf("часовой агрегат затёрт частичным окном: rx=%d, ожидалось 60", rx)
	}

	// Следующее окно уже не включает час base — значение должно сохраниться.
	if err := st.RollupTraffic(ctx, base+4*3600, base+4*3600+600); err != nil {
		t.Fatal(err)
	}
	rx, _, _ = st.TrafficTotal(ctx, StepHour, ScopeClient, 1, base, base+3599)
	if rx != 60 {
		t.Fatalf("повторный rollup изменил закрытый час: rx=%d", rx)
	}
}

func TestTrafficTotalsNotLimitedByTop(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	base := TruncateBucket(time.Now(), StepHour)
	_ = st.AddTraffic(ctx, StepMinute, ScopeClient, 1, base, 100, 10)
	_ = st.AddTraffic(ctx, StepMinute, ScopeClient, 2, base, 200, 20)
	_ = st.AddTraffic(ctx, StepMinute, ScopeClient, 3, base, 300, 30)

	_, ids, err := st.TopTraffic(ctx, StepMinute, ScopeClient, base, base+3599, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("top должен вернуть одну запись: %v", ids)
	}
	rx, tx, err := st.TrafficTotals(ctx, StepMinute, ScopeClient, base, base+3599)
	if err != nil {
		t.Fatal(err)
	}
	if rx != 600 || tx != 60 {
		t.Fatalf("общий итог должен учитывать все ref_id: rx=%d tx=%d", rx, tx)
	}
}
