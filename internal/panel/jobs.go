package panel

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"vpnpanel/internal/secret"
)

// Job — фоновая операция с журналом (ТЗ §10: прогресс и лог).
type Job struct {
	ID         string
	Kind       string
	Subject    string
	Status     string // running | done | failed
	StartedAt  time.Time
	FinishedAt time.Time
	Error      string
	Log        []string
	Result     map[string]any
}

// jobRunner хранит задачи в памяти: установка узла живёт минуты, переживать
// перезапуск панели ей не нужно (прогресс виден только в интерфейсе).
type jobRunner struct {
	mu    sync.Mutex
	jobs  map[string]*Job
	order []string
	log   *slog.Logger
}

func newJobRunner(log *slog.Logger) *jobRunner {
	return &jobRunner{jobs: map[string]*Job{}, log: log}
}

// Start создаёт задачу.
func (r *jobRunner) Start(kind, subject string) (*Job, error) {
	id, err := secret.Token(9)
	if err != nil {
		return nil, err
	}
	job := &Job{
		ID:        id,
		Kind:      kind,
		Subject:   subject,
		Status:    "running",
		StartedAt: time.Now(),
	}
	r.mu.Lock()
	r.jobs[id] = job
	r.order = append(r.order, id)
	// Держим не более 50 задач.
	for len(r.order) > 50 {
		delete(r.jobs, r.order[0])
		r.order = r.order[1:]
	}
	r.mu.Unlock()
	return job, nil
}

// Get возвращает задачу.
func (r *jobRunner) Get(id string) (*Job, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	return j, ok
}

// Snapshot возвращает снимок задачи (для API).
func (r *jobRunner) Snapshot(id string) (map[string]any, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return nil, false
	}
	out := map[string]any{
		"id":         j.ID,
		"kind":       j.Kind,
		"subject":    j.Subject,
		"status":     j.Status,
		"started_at": j.StartedAt.UTC().Format(time.RFC3339),
		"log":        append([]string(nil), j.Log...),
	}
	if !j.FinishedAt.IsZero() {
		out["finished_at"] = j.FinishedAt.UTC().Format(time.RFC3339)
	}
	if j.Error != "" {
		out["error"] = j.Error
	}
	if j.Result != nil {
		out["result"] = j.Result
	}
	return out, true
}

// append добавляет строку в журнал задачи.
func (r *jobRunner) append(id, line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return
	}
	ts := time.Now().Format("15:04:05")
	for _, part := range strings.Split(strings.TrimRight(line, "\n"), "\n") {
		if part == "" {
			continue
		}
		j.Log = append(j.Log, ts+"  "+part)
	}
	if len(j.Log) > 500 {
		j.Log = j.Log[len(j.Log)-500:]
	}
}

// finish закрывает задачу.
func (r *jobRunner) finish(id, status, errMsg string, result map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return
	}
	j.Status = status
	j.FinishedAt = time.Now()
	j.Error = errMsg
	j.Result = result
}

// LogText возвращает журнал задачи одной строкой.
func (r *jobRunner) LogText(id string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return ""
	}
	return strings.Join(j.Log, "\n")
}

// jobLog — удобный писатель журнала задачи.
type jobLog struct {
	runner *jobRunner
	id     string
}

func (l jobLog) Printf(format string, args ...any) {
	l.runner.append(l.id, fmt.Sprintf(format, args...))
}

func (l jobLog) Line(s string) { l.runner.append(l.id, s) }
