package panel

import (
	"context"
	"net/http"
	"strconv"
)

// handleNodeUpdateAgent переустанавливает бинарник агента (обновление версии).
func (p *Panel) handleNodeUpdateAgent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	node, err := p.st.Node(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "узел не найден")
		return
	}
	if len(node.SSHSecret) == 0 {
		writeErr(w, http.StatusBadRequest, "no_ssh",
			"доступ к узлу не сохранён: переустановите агент через мастер добавления узла")
		return
	}
	raw, err := p.secrets.Open(node.SSHSecret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать SSH-доступ")
		return
	}
	target := sshTarget{
		Address: node.Address,
		Port:    node.SSHPort,
		User:    node.SSHUser,
		Auth:    node.SSHAuth,
		Secret:  raw,
	}

	job, err := p.jobs.Start("node.update_agent", node.Name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать задачу")
		return
	}
	p.audit(r, "node.update_agent", node.Name, "ok", "")

	go func() {
		jl := jobLog{runner: p.jobs, id: job.ID}
		err := p.updateAgent(context.Background(), node, target, jl)
		if err != nil {
			jl.Printf("ОШИБКА: %v", err)
			p.jobs.finish(job.ID, "failed", err.Error(), nil)
			return
		}
		p.jobs.finish(job.ID, "ok", "", nil)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": job.ID})
}
