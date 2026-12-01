// Package protocol описывает сообщения между панелью и агентом.
//
// Совместимость: панель принимает агентов с ProtocolVersion в диапазоне
// [Version-1, Version]; агент, увидев более новую панель, сообщает свою версию
// и ждёт команды обновления.
package protocol

import "encoding/json"

// Version — текущая версия протокола.
const Version = 1

// Типы сообщений.
const (
	TypeHello     = "agent.hello"
	TypeHeartbeat = "agent.heartbeat"
	TypeEvent     = "agent.event"
	TypeCommand   = "panel.command"
	TypeResult    = "agent.result"
)

// Имена команд (белый список операций, ТЗ §4.3).
const (
	CmdPing           = "ping"
	CmdStatus         = "status"
	CmdCollect        = "collect"
	CmdLogs           = "logs"
	CmdApply          = "apply"
	CmdRollback       = "rollback"
	CmdPanelEndpoints = "panel.endpoints"
	CmdExitProbe      = "exit.probe"
)

// Envelope — конверт любого сообщения.
type Envelope struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Resources — ресурсы узла.
type Resources struct {
	CPUCount   int     `json:"cpu_count"`
	CPUPercent float64 `json:"cpu_percent"`
	MemTotal   int64   `json:"mem_total"`
	MemUsed    int64   `json:"mem_used"`
	DiskTotal  int64   `json:"disk_total"`
	DiskUsed   int64   `json:"disk_used"`
	Load1      float64 `json:"load1"`
	Uptime     int64   `json:"uptime"`
	// Суммарные счётчики сети по всем интерфейсам, кроме loopback.
	RxBytes int64 `json:"rx_bytes"`
	TxBytes int64 `json:"tx_bytes"`
}

// Hello — первое сообщение агента после подключения.
type Hello struct {
	AgentVersion    string    `json:"agent_version"`
	ProtocolVersion int       `json:"protocol_version"`
	Hostname        string    `json:"hostname"`
	OS              string    `json:"os"`
	Arch            string    `json:"arch"`
	Kernel          string    `json:"kernel"`
	DockerVersion   string    `json:"docker_version"`
	Resources       Resources `json:"resources"`
	StartedAt       int64     `json:"started_at"`
}

// Container — состояние контейнера на узле.
type Container struct {
	Name   string            `json:"name"`
	Image  string            `json:"image"`
	State  string            `json:"state"`
	Status string            `json:"status"`
	Health string            `json:"health"`
	Labels map[string]string `json:"labels,omitempty"`
}

// Heartbeat — периодический отчёт агента.
type Heartbeat struct {
	At         int64       `json:"at"`
	Resources  Resources   `json:"resources"`
	Containers []Container `json:"containers,omitempty"`
}

// Event — событие, которое агент передаёт панели.
type Event struct {
	At       int64  `json:"at"`
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Details  string `json:"details"`
}

// Command — команда панели агенту.
type Command struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Result — ответ агента на команду.
type Result struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// StatusData — ответ на команду status.
type StatusData struct {
	Hostname      string      `json:"hostname"`
	OS            string      `json:"os"`
	Arch          string      `json:"arch"`
	Kernel        string      `json:"kernel"`
	DockerVersion string      `json:"docker_version"`
	AgentVersion  string      `json:"agent_version"`
	Resources     Resources   `json:"resources"`
	Containers    []Container `json:"containers"`
}

// LogsArgs — параметры команды logs.
type LogsArgs struct {
	Container string `json:"container"`
	Lines     int    `json:"lines"`
}

// LogsData — ответ на команду logs.
type LogsData struct {
	Container string `json:"container"`
	Lines     string `json:"lines"`
}

// ExitProbeArgs — параметры проверки выхода.
type ExitProbeArgs struct {
	Mark       int    `json:"mark"`
	URL        string `json:"url"`
	TimeoutSec int    `json:"timeout_sec"`
	// RTTOnly проверяет только TCP-доступность, без скачивания.
	RTTOnly bool `json:"rtt_only,omitempty"`
}

// ExitProbeData — результат проверки выхода.
type ExitProbeData struct {
	RTTMs        int    `json:"rtt_ms"`
	DownloadKbps int    `json:"download_kbps"`
	Bytes        int64  `json:"bytes"`
	Error        string `json:"error,omitempty"`
}
