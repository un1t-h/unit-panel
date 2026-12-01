package panel

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiterBackoff(t *testing.T) {
	l := newLimiter()
	ip := "10.0.0.1"

	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("первая попытка должна разрешаться")
	}

	// Первые две неудачи не блокируют.
	l.Fail(ip)
	l.Fail(ip)
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("две неудачи не должны блокировать")
	}

	// Третья включает задержку.
	l.Fail(ip)
	if ok, wait := l.Allow(ip); ok || wait <= 0 {
		t.Fatalf("после трёх неудач ожидалась задержка, получено ok=%v wait=%v", ok, wait)
	}

	// Сброс после успешного входа.
	l.Success(ip)
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("после успеха блокировка снимается")
	}
}

func TestLimiterHardBlock(t *testing.T) {
	l := newLimiter()
	ip := "10.0.0.2"
	for i := 0; i < hardThreshold; i++ {
		l.Fail(ip)
	}
	ok, wait := l.Allow(ip)
	if ok {
		t.Fatal("после жёсткого порога вход запрещён")
	}
	if wait < time.Minute {
		t.Fatalf("ожидалась длительная блокировка, получено %v", wait)
	}
}

func TestBackoffBounds(t *testing.T) {
	if d := backoff(3); d != time.Second {
		t.Errorf("backoff(3) = %v", d)
	}
	if d := backoff(100); d != maxDelay {
		t.Errorf("backoff(100) = %v, ожидался потолок %v", d, maxDelay)
	}
}

func TestGlobalFailuresDoNotBlockLogin(t *testing.T) {
	l := newLimiter()
	// Распределённый перебор: много IP, много неудач.
	for i := 0; i < 200; i++ {
		l.Fail(fmt.Sprintf("203.0.113.%d", i%250))
	}
	if ok, wait := l.Allow("198.51.100.10"); !ok {
		t.Fatalf("глобальные неудачи не должны блокировать вход: wait=%v", wait)
	}
}
