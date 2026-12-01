export type ApiError = {
  status: number;
  code: string;
  message: string;
};

let csrfToken = '';
let unauthorizedHandler: (() => void) | null = null;

export function setCsrf(token: string): void {
  csrfToken = token;
}

export function getCsrf(): string {
  return csrfToken;
}

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrfToken) headers['X-CSRF-Token'] = csrfToken;

  const res = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text) as unknown;
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    if (res.status === 401 && unauthorizedHandler) {
      unauthorizedHandler();
    }
    const obj = (data ?? {}) as { code?: string; message?: string };
    throw {
      status: res.status,
      code: obj.code ?? 'error',
      message: obj.message ?? 'Ошибка запроса',
    } satisfies ApiError;
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, body),
  del: <T>(path: string) => request<T>('DELETE', path),
};

export function isApiError(e: unknown): e is ApiError {
  return typeof e === 'object' && e !== null && 'code' in e && 'status' in e;
}

export function errorText(e: unknown): string {
  if (isApiError(e)) return e.message;
  if (e instanceof Error) return e.message;
  return 'Неизвестная ошибка';
}

export type SetupStatus = {
  needs_setup: boolean;
  version: string;
  protocol_version: number;
};

export type Me = {
  username: string;
  csrf: string;
  totp_enabled: boolean;
  recovery_codes_left: number;
  session_expires_at: string;
};

export type SystemInfo = {
  version: string;
  version_full: string;
  protocol_version: number;
  mode: string;
  listen: string;
  tls: boolean;
  public_warning: boolean;
  data_dir: string;
  schema_version: number;
  started_at: string;
  now: string;
};

export type AccessInfo = {
  listen: string;
  kind: string;
  tls: boolean;
  public_warning: boolean;
  mode: string;
  ssh_hint: string;
  published: boolean;
  rebind_allowed: boolean;
};

export type SessionItem = {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  ip: string;
  user_agent: string;
  current: boolean;
};

export type AuditItem = {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  result: string;
  details: string;
  ip: string;
  user_agent: string;
};

export type EventItem = {
  id: number;
  at: string;
  type: string;
  severity: string;
  message: string;
  details: string;
};

export type NodeResources = {
  cpu_count?: number;
  cpu_percent?: number;
  mem_total?: number;
  mem_used?: number;
  disk_total?: number;
  disk_used?: number;
  load1?: number;
  uptime?: number;
};

export type NodeItem = {
  public_address: string;
  client_host: string;
  id: number;
  name: string;
  address: string;
  ssh_port: number;
  ssh_user: string;
  ssh_auth: string;
  has_ssh_secret: boolean;
  host_fingerprint: string;
  roles: string[];
  status: string;
  status_message: string;
  agent_version: string;
  protocol_version: number;
  os: string;
  arch: string;
  kernel: string;
  docker_version: string;
  resources: NodeResources;
  online: boolean;
  last_seen_at?: string;
  created_at: string;
  cert_not_after?: string;
};

export type ProbeReport = {
  fingerprint: string;
  key_type?: string;
  confirmed: boolean;
  report?: {
    os: string;
    os_version: string;
    arch: string;
    root: boolean;
    sudo_nopass: boolean;
    docker: boolean;
    docker_version: string;
    disk_free_mb: number;
    mem_mb: number;
    ip_forward: number;
    firewall: string;
    nft_lines: number;
    iptables_rules: number;
    time_sync: string;
    panel_reachable: boolean;
    panel_addr: string;
  };
  changes?: string[];
  warnings?: string[];
  blockers?: string[];
};

export type JobView = {
  id: string;
  kind: string;
  subject: string;
  status: 'running' | 'done' | 'failed';
  started_at: string;
  finished_at?: string;
  log: string[];
  error?: string;
  result?: { node_id?: number };
};

export type ProfileItem = {
  id: number;
  node_id: number;
  node_name: string;
  protocol: string;
  label: string;
  address: string;
  public_key: string;
  obfuscation: string;
  endpoint: string;
  revoked: boolean;
  created_at: string;
  rx_bytes: number;
  tx_bytes: number;
  last_handshake?: string;
};

export type ClientItem = {
  id: number;
  name: string;
  notes: string;
  enabled: boolean;
  created_at: string;
  profiles: ProfileItem[];
};

export type ShareInfo = {
  path: string;
  expires_at: string;
  max_uses: number;
};

export type ServiceItem = {
  id: number;
  type: string;
  name: string;
  port: number;
  proto: string;
  subnet: string;
  mtu?: number;
  state: string;
  container: string;
  endpoint: string;
  obfuscation: string;
};

export type RevisionItem = {
  number: number;
  status: string;
  error: string;
  created_at: string;
};

export type LinkItem = {
  id: number;
  name: string;
  entry_node_id: number;
  entry_name: string;
  exit_node_id: number;
  exit_name: string;
  port: number;
  username: string;
  state: string;
  endpoint: string;
  created_at: string;
};

export type ChainItem = {
  backup_chain_id?: number | null;
  active?: boolean;
  id: number;
  name: string;
  entry_node_id: number;
  exit_node_id: number;
  mode: 'ru-direct' | 'blocked-only';
  on_failure: 'fail-closed' | 'fail-open';
  links: number[];
  balance?: boolean;
  link_meta?: ChainLinkMeta[];
};

export type ChainLinkMeta = {
  link_id: number;
  position: number;
  weight: number;
  enabled: boolean;
};

export type ExitHealth = {
  link_id: number;
  rtt_ms: number;
  download_kbps: number;
  upload_kbps: number;
  cpu_percent: number;
  load1: number;
  checked_at: string;
  error: string;
};

export type ClientExit = {
  profile_id: number;
  link_id: number;
  manual: boolean;
  reason: string;
  assigned_at: string;
};

export type ClientProfileLive = {
  profile_id: number;
  client_id: number;
  client_name: string;
  label: string;
  address: string;
  node_id: number;
  link_id: number;
  online: boolean;
  last_handshake: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_bps: number;
  tx_bps: number;
};

export type ExitSample = {
  link_id: number;
  at: number;
  rtt_ms: number;
  download_kbps: number;
  cpu_percent: number;
  load1: number;
};

export type RoutingList = {
  key: string;
  name: string;
  url: string;
  kind: string;
  target: string;
  enabled: boolean;
  license: string;
  entries: number;
  error: string;
  sha256: string;
  updated_at: string;
};

export type RuleItem = {
  id: number;
  action: string;
  kind: string;
  value: string;
  note: string;
};

export type RoutingState = {
  chains: { id: number; name: string; mode: string; on_failure: string }[];
  lists: RoutingList[];
  rules: RuleItem[];
};

export type PlanResult = {
  query: string;
  kind: string;
  action: string;
  reason: string;
};

export type StatsTopItem = {
  ref_id: number;
  name: string;
  rx_bytes: number;
  tx_bytes: number;
};

export type StatsTop = {
  step: string;
  top: StatsTopItem[];
  total_rx: number;
  total_tx: number;
};

export type StatusItem = {
  client_id: number;
  client: string;
  profile_id: number;
  address: string;
  node_id: number;
  online: boolean;
  last_handshake?: string;
  rx_bytes_24h: number;
  tx_bytes_24h: number;
};

export type BackupItem = {
  name: string;
  size: number;
  created_at: string;
  sha256: string;
};

export type BackupSchedule = {
  enabled: boolean;
  interval_hours: number;
  keep: number;
};
