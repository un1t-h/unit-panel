import { useCallback, useEffect, useRef, useState } from 'react';
import {
  api,
  errorText,
  type ChainItem,
  type ClientExit,
  type ClientItem,
  type LinkItem,
  type NodeItem,
  type ProfileItem,
  type ShareInfo,
} from '../api';
import { t } from '../i18n';
import { copyText } from '../clipboard';

type TopologyMini = {
  chains: ChainItem[];
  links: LinkItem[];
  client_exits: ClientExit[];
};

export default function Clients() {
  const [clients, setClients] = useState<ClientItem[]>([]);
  const [nodes, setNodes] = useState<NodeItem[]>([]);
  const [topology, setTopology] = useState<TopologyMini>({ chains: [], links: [], client_exits: [] });
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const [config, setConfig] = useState<{ profile: ProfileItem; conf: string; qr: string } | null>(null);
  const [share, setShare] = useState<{ profile: ProfileItem; info: ShareInfo } | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [query, setQuery] = useState('');

  const load = useCallback(async () => {
    try {
      const [c, n] = await Promise.all([
        api.get<{ clients: ClientItem[] }>('/api/clients'),
        api.get<{ nodes: NodeItem[] }>('/api/nodes'),
      ]);
      setClients(c.clients ?? []);
      setNodes(n.nodes ?? []);
      setError('');
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  const loadTopology = useCallback(async () => {
    try {
      const tp = await api.get<TopologyMini>('/api/topology');
      setTopology({
        chains: tp.chains ?? [],
        links: tp.links ?? [],
        client_exits: tp.client_exits ?? [],
      });
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  const refresh = useCallback(async () => {
    await Promise.all([load(), loadTopology()]);
  }, [load, loadTopology]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(id);
  }, [load]);

  useEffect(() => {
    if (open === null) {
      setTopology({ chains: [], links: [], client_exits: [] });
      return;
    }
    void loadTopology();
    const id = window.setInterval(() => void loadTopology(), 30000);
    return () => window.clearInterval(id);
  }, [open, loadTopology]);

  useEffect(() => {
    setSelected(new Set());
  }, [open]);

  const showConfig = async (profile: ProfileItem) => {
    setError('');
    try {
      const res = await api.get<{ conf: string }>(`/api/profiles/${profile.id}/config`);
      setConfig({ profile, conf: res.conf, qr: `/api/profiles/${profile.id}/qr.png` });
    } catch (e) {
      setError(errorText(e));
    }
  };

  const makeShare = async (profile: ProfileItem, ttl: number, uses: number) => {
    setError('');
    try {
      const info = await api.post<ShareInfo>(`/api/profiles/${profile.id}/share`, {
        ttl_minutes: ttl,
        max_uses: uses,
      });
      setShare({ profile, info });
    } catch (e) {
      setError(errorText(e));
    }
  };

  const renameProfile = async (profile: ProfileItem) => {
    const label = window.prompt(t('clients.rename_prompt'), profile.label ?? '');
    if (label === null) return;
    try {
      await api.patch(`/api/profiles/${profile.id}`, { label });
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const exitsForNode = (nodeID: number): LinkItem[] => {
    const chain =
      topology.chains.find((c) => c.entry_node_id === nodeID && c.active) ??
      topology.chains.find((c) => c.entry_node_id === nodeID);
    if (!chain) return [];
    return chain.links
      .map((id) => topology.links.find((l) => l.id === id))
      .filter((l): l is LinkItem => !!l);
  };

  const assignmentFor = (profileID: number): ClientExit | undefined =>
    topology.client_exits.find((a) => a.profile_id === profileID);

  const setProfileExit = async (profile: ProfileItem, linkID: number) => {
    try {
      if (linkID === 0) {
        await api.del(`/api/profiles/${profile.id}/exit`);
      } else {
        await api.put(`/api/profiles/${profile.id}/exit`, { link_id: linkID });
      }
      await refresh();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const toggleSelected = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const bulkSetExit = async (profiles: ProfileItem[], linkID: number) => {
    const targets = profiles.filter((p) => !p.revoked);
    if (targets.length === 0) return;
    try {
      for (const prof of targets) {
        if (linkID === 0) await api.del(`/api/profiles/${prof.id}/exit`);
        else await api.put(`/api/profiles/${prof.id}/exit`, { link_id: linkID });
      }
      setSelected(new Set());
      await refresh();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const deleteProfiles = async (profiles: ProfileItem[]) => {
    if (profiles.length === 0) return;
    if (!window.confirm(t('clients.bulk_delete_confirm', { n: profiles.length }))) return;
    try {
      for (const prof of profiles) await api.del(`/api/profiles/${prof.id}`);
      setSelected(new Set());
      await refresh();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const toggle = async (c: ClientItem) => {
    try {
      await api.post(`/api/clients/${c.id}/enable`, { enabled: !c.enabled });
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const remove = async (c: ClientItem) => {
    if (!window.confirm(t('clients.remove_confirm', { name: c.name }))) return;
    try {
      await api.del(`/api/clients/${c.id}?confirm_name=${encodeURIComponent(c.name)}`);
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const visibleClients = clients.filter((c) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      c.name.toLowerCase().includes(q) ||
      c.notes.toLowerCase().includes(q) ||
      c.profiles.some(
        (p) =>
          p.address.includes(q) ||
          p.label.toLowerCase().includes(q) ||
          p.node_name.toLowerCase().includes(q),
      )
    );
  });

  return (
    <div className="stack">
      <div className="row between">
        <div>
          <h1>{t('clients.title')}</h1>
          <p className="muted small">{t('clients.subtitle')}</p>
        </div>
        <div className="row gap clients-toolbar">
          <input
            className="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('clients.search')}
          />
          <button className="primary" onClick={() => setCreating(!creating)}>
            {t('clients.add')}
          </button>
        </div>
      </div>

      {error && <p className="error">{error}</p>}

      <div className="client-summary">
        <span>
          <strong>{clients.length}</strong> {t('clients.metric.clients')}
        </span>
        <span>
          <strong>{clients.reduce((n, c) => n + c.profiles.length, 0)}</strong>{' '}
          {t('clients.metric.profiles')}
        </span>
        <span>
          <strong>
            {clients.reduce(
              (n, c) => n + c.profiles.filter((p) => !p.revoked && profileOnline(p)).length,
              0,
            )}
          </strong>{' '}
          {t('clients.metric.online')}
        </span>
      </div>

      {creating && (
        <CreateClient
          nodes={nodes}
          onCancel={() => setCreating(false)}
          onDone={() => {
            setCreating(false);
            void load();
          }}
        />
      )}

      {clients.length === 0 && !creating && (
        <div className="card">
          <p className="muted">{t('clients.empty')}</p>
        </div>
      )}
      {clients.length > 0 && visibleClients.length === 0 && (
        <div className="card">
          <p className="muted">{t('clients.not_found')}</p>
        </div>
      )}

      <div className="client-list">
        {visibleClients.map((c) => {
          const selectedProfiles = c.profiles.filter((p) => selected.has(p.id));
          const selectedNodes = new Set(selectedProfiles.map((p) => p.node_id));
          const bulkExits = selectedNodes.size === 1 ? exitsForNode([...selectedNodes][0]!) : [];
          const addresses = c.profiles.map((p) => p.address);
          const traffic = c.profiles.reduce((n, p) => n + p.rx_bytes + p.tx_bytes, 0);
          const online = c.profiles.filter((p) => !p.revoked && profileOnline(p)).length;
          return (
            <div className={`client-card ${open === c.id ? 'open' : ''}`} key={c.id}>
              <div className="client-row">
                <button
                  className="client-toggle"
                  onClick={() => setOpen(open === c.id ? null : c.id)}
                  aria-expanded={open === c.id}
                >
                  <span className={`client-state ${c.enabled ? 'on' : 'off'}`} />
                  <span className="client-identity">
                    <strong>{c.name}</strong>
                    <span className="muted small">
                      {c.notes || t('clients.profiles_count', { n: c.profiles.length })}
                    </span>
                  </span>
                  <span className="client-addresses mono">
                    {addresses.slice(0, 2).join(', ')}
                    {addresses.length > 2 ? ` +${addresses.length - 2}` : ''}
                  </span>
                  <span className="client-traffic small">
                    ↓ {fmtBytes(c.profiles.reduce((n, p) => n + p.rx_bytes, 0))} · ↑{' '}
                    {fmtBytes(c.profiles.reduce((n, p) => n + p.tx_bytes, 0))}
                  </span>
                  <span className="badge ok-list">{online > 0 ? `${online}/${c.profiles.length}` : '0'}</span>
                  <span className={`badge ${c.enabled ? 'ok' : 'info'}`}>
                    {c.enabled ? t('clients.enabled') : t('clients.disabled')}
                  </span>
                  <span className="client-chevron">{open === c.id ? '▴' : '▾'}</span>
                </button>
                <button className="ghost small" onClick={() => void toggle(c)}>
                  {c.enabled ? t('clients.disable') : t('clients.enable')}
                </button>
              </div>

              {open === c.id && (
                <div className="client-detail">
                  <div className="row between detail-toolbar">
                    <span className="muted small">
                      {t('clients.profiles_count', { n: c.profiles.length })} ·{' '}
                      {t('clients.traffic_total', { value: fmtBytes(traffic) })}
                    </span>
                    <div className="row gap">
                      <button className="ghost small" onClick={() => void toggle(c)}>
                        {c.enabled ? t('clients.disable') : t('clients.enable')}
                      </button>
                      <AddProfile clientID={c.id} nodes={nodes} onDone={refresh} onError={setError} />
                      <button className="danger small" onClick={() => void remove(c)}>
                        {t('clients.remove')}
                      </button>
                    </div>
                  </div>

                  {selectedProfiles.length > 0 && (
                    <div className="bulk-actions">
                      <strong>{t('clients.selected', { n: selectedProfiles.length })}</strong>
                      <select
                        defaultValue={-1}
                        disabled={bulkExits.length === 0}
                        onChange={(e) => {
                          const value = Number(e.target.value);
                          if (value >= 0) void bulkSetExit(selectedProfiles, value);
                        }}
                      >
                        <option value={-1}>
                          {bulkExits.length === 0
                            ? t('clients.bulk_exit_mixed')
                            : t('clients.bulk_exit')}
                        </option>
                        <option value={0}>{t('clients.exit.auto')}</option>
                        {bulkExits.map((l) => (
                          <option key={l.id} value={l.id}>
                            {l.name} → {l.exit_name}
                          </option>
                        ))}
                      </select>
                      <button className="danger small" onClick={() => void deleteProfiles(selectedProfiles)}>
                        {t('clients.bulk_delete')}
                      </button>
                      <button className="ghost small" onClick={() => setSelected(new Set())}>
                        {t('clients.clear_selection')}
                      </button>
                    </div>
                  )}

                  <div className="profile-list">
                    {c.profiles.map((prof) => {
                      const exits = exitsForNode(prof.node_id);
                      const assignment = assignmentFor(prof.id);
                      return (
                        <ProfileRow
                          key={prof.id}
                          profile={prof}
                          exitLinks={exits}
                          assignment={assignment}
                          selected={selected.has(prof.id)}
                          onToggle={() => toggleSelected(prof.id)}
                          onExit={(linkID) => void setProfileExit(prof, linkID)}
                          onRename={() => void renameProfile(prof)}
                          onConfig={() => void showConfig(prof)}
                          onShare={() => void makeShare(prof, 60, 1)}
                          onRevoke={async () => {
                            if (!window.confirm(t('clients.revoke_confirm', { name: c.name }))) return;
                            try {
                              await api.post(`/api/profiles/${prof.id}/revoke`);
                              await refresh();
                            } catch (e) {
                              setError(errorText(e));
                            }
                          }}
                          onDelete={() => void deleteProfiles([prof])}
                        />
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {config && (
        <Modal title={`${t('clients.config')} · ${config.profile.address}`} onClose={() => setConfig(null)}>
          <div className="qr">
            <img src={config.qr} alt="QR" width={300} height={300} />
          </div>
          <p className="muted small">{t('clients.scan_hint')}</p>
          <pre className="logs">{config.conf}</pre>
          <div className="row gap">
            <button
              className="ghost"
              onClick={() => {
                const blob = new Blob([config.conf], { type: 'text/plain' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `vpn-${config.profile.address}.conf`;
                a.click();
                URL.revokeObjectURL(url);
              }}
            >
              {t('clients.download')}
            </button>
          </div>
        </Modal>
      )}

      {share && (
        <Modal title={t('clients.link_title')} onClose={() => setShare(null)}>
          <p className="muted small">
            {t('clients.link_hint')} · {t('clients.link_expires')}:{' '}
            {new Date(share.info.expires_at).toLocaleString()}
          </p>
          <pre className="logs">{window.location.origin + share.info.path}</pre>
          <div className="row gap">
            <button
              className="primary"
              onClick={() => void copyText(window.location.origin + share.info.path)}
            >
              {t('app.copy')}
            </button>
            <a className="btn" href={share.info.path} target="_blank" rel="noreferrer">
              {t('clients.link_open')}
            </a>
          </div>
        </Modal>
      )}
    </div>
  );
}

function profileOnline(profile: ProfileItem): boolean {
  if (!profile.last_handshake) return false;
  return Date.now() - new Date(profile.last_handshake).getTime() < 5 * 60 * 1000;
}

function ProfileRow({
  profile,
  exitLinks,
  assignment,
  selected,
  onToggle,
  onExit,
  onRename,
  onConfig,
  onShare,
  onRevoke,
  onDelete,
}: {
  profile: ProfileItem;
  exitLinks: LinkItem[];
  assignment?: ClientExit;
  selected: boolean;
  onToggle: () => void;
  onExit: (linkID: number) => void;
  onRename: () => void;
  onConfig: () => void;
  onShare: () => void;
  onRevoke: () => void;
  onDelete: () => void;
}) {
  const online = profileOnline(profile);
  // Автоматическое закрепление тоже хранится в client_exit, но с manual=false.
  // В списке оно должно оставаться «автоматически», а не выглядеть ручным.
  const autoExit =
    assignment && !assignment.manual
      ? exitLinks.find((l) => l.id === assignment.link_id)
      : undefined;
  const menuRef = useRef<HTMLDetailsElement>(null);
  const [menuUp, setMenuUp] = useState(false);
  return (
    <div className={`profile-row ${profile.revoked ? 'revoked' : ''}`}>
      <input
        type="checkbox"
        className="profile-check"
        checked={selected}
        onChange={onToggle}
        aria-label={t('clients.select_profile')}
      />
      <div className="profile-main">
        <strong>{profile.label || t('clients.profile.unnamed')}</strong>
        <span className="mono small">{profile.address}</span>
        <span className="muted small">
          {profile.node_name} · {profile.obfuscation}
        </span>
      </div>
      <span className={`badge ${profile.revoked ? 'info' : online ? 'ok' : 'info'}`}>
        {profile.revoked
          ? t('clients.revoked')
          : online
            ? t('stats.online_now')
            : t('stats.offline_now')}
      </span>
      <span className="profile-traffic small">
        ↓ {fmtBytes(profile.rx_bytes)} · ↑ {fmtBytes(profile.tx_bytes)}
      </span>
      {!profile.revoked && exitLinks.length > 0 ? (
        <select
          className="exit-select"
          value={assignment?.manual ? assignment.link_id : 0}
          onChange={(e) => onExit(Number(e.target.value))}
          title={t('clients.exit')}
        >
          <option value={0}>
            {autoExit
              ? t('clients.exit.auto_current', { name: autoExit.name })
              : t('clients.exit.auto')}
          </option>
          {exitLinks.map((l) => (
            <option key={l.id} value={l.id}>
              {l.name} → {l.exit_name}
            </option>
          ))}
        </select>
      ) : (
        <span />
      )}
      <details className={`profile-menu ${menuUp ? 'up' : ''}`} ref={menuRef}>
        <summary
          aria-label={t('clients.actions')}
          onClick={() => {
            const el = menuRef.current;
            if (!el || el.open) return;
            // У нижнего края окна раскрываем меню вверх, чтобы оно не уходило
            // за пределы viewport.
            setMenuUp(window.innerHeight - el.getBoundingClientRect().bottom < 220);
          }}
        >
          ⋯
        </summary>
        <div className="profile-menu-panel">
          <button className="ghost small" onClick={onRename}>
            {t('clients.rename')}
          </button>
          {!profile.revoked && (
            <>
              <button className="ghost small" onClick={onConfig}>
                {t('clients.config')}
              </button>
              <button className="ghost small" onClick={onShare}>
                {t('clients.link')}
              </button>
              <button className="ghost small" onClick={onRevoke}>
                {t('clients.revoke')}
              </button>
            </>
          )}
          <button className="danger small" onClick={onDelete}>
            {t('clients.delete_profile')}
          </button>
        </div>
      </details>
    </div>
  );
}

function AddProfile({
  clientID,
  nodes,
  onDone,
  onError,
}: {
  clientID: number;
  nodes: NodeItem[];
  onDone: () => Promise<void>;
  onError: (s: string) => void;
}) {
  const online = nodes.filter(
    (n) => n.online && (n.roles.includes('entry') || n.roles.includes('relay')),
  );
  const [open, setOpen] = useState(false);
  const [label, setLabel] = useState('');
  const [nodeID, setNodeID] = useState<number>(online[0]?.id ?? 0);
  const [obf, setObf] = useState<'compat' | 'awg3'>('compat');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!online.some((n) => n.id === nodeID)) setNodeID(online[0]?.id ?? 0);
  }, [nodes, nodeID]);

  if (!open) {
    return (
      <button
        className="ghost small add-profile-button"
        disabled={online.length === 0}
        onClick={() => setOpen(true)}
      >
        + {t('clients.add_profile')}
      </button>
    );
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post(`/api/clients/${clientID}/profiles`, {
        node_id: nodeID,
        label,
        obfuscation: obf,
      });
      setOpen(false);
      setLabel('');
      await onDone();
    } catch (err) {
      onError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="add-profile" onSubmit={(e) => void submit(e)}>
      <div className="row between">
        <strong>{t('clients.add_profile')}</strong>
        <button type="button" className="ghost small" onClick={() => setOpen(false)}>
          {t('app.cancel')}
        </button>
      </div>
      <div className="grid two">
        <label className="field">
          <span className="label">{t('clients.profile_label')}</span>
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder={t('clients.profile_label_ph')}
            maxLength={64}
          />
        </label>
        <label className="field">
          <span className="label">{t('clients.node')}</span>
          <select value={nodeID} onChange={(e) => setNodeID(Number(e.target.value))}>
            {online.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.address})
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t('clients.obfuscation')}</span>
          <select value={obf} onChange={(e) => setObf(e.target.value as 'compat' | 'awg3')}>
            <option value="compat">{t('clients.profile.compat')}</option>
            <option value="awg3">{t('clients.profile.awg3')}</option>
          </select>
        </label>
      </div>
      <button className="primary" type="submit" disabled={busy || nodeID === 0}>
        {busy ? t('app.loading') : t('clients.create_profile')}
      </button>
    </form>
  );
}

function CreateClient({
  nodes,
  onCancel,
  onDone,
}: {
  nodes: NodeItem[];
  onCancel: () => void;
  onDone: () => void;
}) {
  const online = nodes.filter((n) => n.online && n.roles.includes('entry'));
  const [name, setName] = useState('');
  const [notes, setNotes] = useState('');
  const [nodeID, setNodeID] = useState<number>(online[0]?.id ?? 0);
  const [obf, setObf] = useState<'compat' | 'awg3'>('compat');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!online.some((n) => n.id === nodeID)) {
      setNodeID(online[0]?.id ?? 0);
    }
  }, [nodes, nodeID]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.post('/api/clients', { name, notes, node_id: nodeID, obfuscation: obf });
      onDone();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="card" onSubmit={(e) => void submit(e)}>
      <h2>{t('clients.add')}</h2>
      <div className="grid two">
        <label className="field">
          <span className="label">{t('clients.name')}</span>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="телефон" required />
        </label>
        <label className="field">
          <span className="label">{t('clients.node')}</span>
          <select value={nodeID} onChange={(e) => setNodeID(Number(e.target.value))}>
            {online.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.address})
              </option>
            ))}
            {online.length === 0 && <option value={0}>{t('clients.no_nodes')}</option>}
          </select>
        </label>
      </div>
      <label className="field">
        <span className="label">{t('clients.obfuscation')}</span>
        <select value={obf} onChange={(e) => setObf(e.target.value as 'compat' | 'awg3')}>
          <option value="compat">{t('clients.profile.compat')}</option>
          <option value="awg3">{t('clients.profile.awg3')}</option>
        </select>
      </label>
      <label className="field">
        <span className="label">{t('clients.notes')}</span>
        <input value={notes} onChange={(e) => setNotes(e.target.value)} />
      </label>
      {error && <p className="error">{error}</p>}
      <div className="row gap">
        <button className="primary" type="submit" disabled={busy || nodeID === 0}>
          {busy ? t('app.loading') : t('clients.create')}
        </button>
        <button type="button" className="ghost" onClick={onCancel}>
          {t('app.cancel')}
        </button>
      </div>
    </form>
  );
}

export function Modal({
  title,
  children,
  onClose,
}: {
  title: string;
  children: React.ReactNode;
  onClose: () => void;
}) {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal card" onClick={(e) => e.stopPropagation()}>
        <div className="row between">
          <h2>{title}</h2>
          <button className="ghost small" onClick={onClose}>
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

function fmtBytes(v: number): string {
  if (!v) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = 0;
  let n = v;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(n < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}
