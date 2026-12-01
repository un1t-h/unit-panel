package panel

import (
	"sync"
	"time"
)

// limiter — защита от перебора пароля: задержки и временная блокировка по IP.
type limiter struct {
	mu       sync.Mutex
	states   map[string]*attemptState
	global   []time.Time // времена неудач по всем IP (для общей блокировки)
	lastSeen time.Time
}

type attemptState struct {
	failures  int
	lastFail  time.Time
	blockedTo time.Time
}

const (
	softThreshold = 3
	hardThreshold = 10
	hardBlock     = 15 * time.Minute
	maxDelay      = 60 * time.Second
	window        = 15 * time.Minute
	globalWindow  = 10 * time.Minute
)

func newLimiter() *limiter {
	return &limiter{states: map[string]*attemptState{}}
}

// Allow сообщает, можно ли сейчас пробовать вход с этого IP.
// Второй результат — сколько нужно подождать.
func (l *limiter) Allow(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()

	// Неудачи по всем IP храним только для диагностики. Глобальная блокировка
	// позволяла любому атакующему запереть вход администратору (DoS).
	if len(l.global) > 0 {
		l.trimGlobal(now)
	}

	st := l.states[ip]
	if st == nil {
		return true, 0
	}
	if now.Before(st.blockedTo) {
		return false, time.Until(st.blockedTo).Round(time.Second)
	}
	if st.failures >= softThreshold {
		delay := backoff(st.failures)
		if wait := delay - now.Sub(st.lastFail); wait > 0 {
			return false, wait.Round(time.Second)
		}
	}
	return true, 0
}

// Fail фиксирует неудачную попытку.
func (l *limiter) Fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	st := l.states[ip]
	if st == nil || now.Sub(st.lastFail) > window {
		st = &attemptState{}
		l.states[ip] = st
	}
	st.failures++
	st.lastFail = now
	if st.failures >= hardThreshold {
		st.blockedTo = now.Add(hardBlock)
		st.failures = 0
	}
	l.global = append(l.global, now)
	l.lastSeen = now
}

// Success сбрасывает счётчик неудач для IP.
func (l *limiter) Success(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.states, ip)
}

func backoff(failures int) time.Duration {
	shift := failures - softThreshold
	if shift < 0 {
		shift = 0
	}
	if shift > 10 {
		shift = 10
	}
	d := time.Duration(1<<uint(shift)) * time.Second
	if d > maxDelay {
		d = maxDelay
	}
	return d
}

func (l *limiter) trimGlobal(now time.Time) {
	cut := now.Add(-globalWindow)
	i := 0
	for i < len(l.global) && l.global[i].Before(cut) {
		i++
	}
	l.global = l.global[i:]
}

func (l *limiter) purge(before time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, st := range l.states {
		if st.lastFail.Before(before) && st.blockedTo.Before(time.Now()) {
			delete(l.states, ip)
		}
	}
}
