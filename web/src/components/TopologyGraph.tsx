import type { ChainItem, ClientExit, ExitHealth, LinkItem, NodeItem } from '../api';
import { t } from '../i18n';

type Props = {
  nodes: NodeItem[];
  links: LinkItem[];
  chains: ChainItem[];
  health: ExitHealth[];
  assignments: ClientExit[];
  selectedLink?: number | null;
  onSelectLink?: (linkID: number) => void;
};

export default function TopologyGraph({
  nodes,
  links,
  chains,
  health,
  assignments,
  selectedLink,
  onSelectLink,
}: Props) {
  if (links.length === 0) {
    return <p className="muted">{t('topology.graph_empty')}</p>;
  }

  const entries = nodes.filter((n) => links.some((l) => l.entry_node_id === n.id));
  const exits = nodes.filter((n) => links.some((l) => l.exit_node_id === n.id));
  const nodeW = 210;
  const nodeH = 62;
  const leftX = 24;
  const rightX = 700;
  const rowH = 88;
  const height = Math.max(300, Math.max(entries.length, exits.length) * rowH + 40);
  const width = 940;
  const entryIndex = new Map(entries.map((n, i) => [n.id, i]));
  const exitIndex = new Map(exits.map((n, i) => [n.id, i]));
  const y = (i: number) => 28 + i * rowH;
  const healthByLink = new Map(health.map((h) => [h.link_id, h]));
  const activeLinks = new Set(chains.filter((c) => c.active).flatMap((c) => c.links));
  const weightByLink = new Map(
    chains.flatMap((c) => c.link_meta ?? []).map((m) => [m.link_id, m.weight]),
  );
  const countByLink = new Map<number, number>();
  for (const a of assignments) {
    countByLink.set(a.link_id, (countByLink.get(a.link_id) ?? 0) + 1);
  }

  return (
    <div className="topology-graph">
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={t('topology.graph')}>
        <defs>
          <linearGradient id="graph-accent" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.25" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.75" />
          </linearGradient>
        </defs>

        <text x={leftX + nodeW / 2} y="14" textAnchor="middle" className="graph-column">
          ENTRY
        </text>
        <text x={rightX + nodeW / 2} y="14" textAnchor="middle" className="graph-column">
          EXIT
        </text>

        {links.map((l) => {
          const ei = entryIndex.get(l.entry_node_id);
          const xi = exitIndex.get(l.exit_node_id);
          if (ei === undefined || xi === undefined) return null;
          const h = healthByLink.get(l.id);
          const down = !!h?.error;
          const active = activeLinks.has(l.id);
          const weight = weightByLink.get(l.id) ?? 1;
          const x1 = leftX + nodeW;
          const y1 = y(ei) + nodeH / 2;
          const x2 = rightX;
          const y2 = y(xi) + nodeH / 2;
          const mx = (x1 + x2) / 2;
          const path = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
          return (
            <g
              key={l.id}
              className={`graph-link ${selectedLink === l.id ? 'selected' : ''}`}
              role="button"
              tabIndex={0}
              onClick={() => onSelectLink?.(l.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') onSelectLink?.(l.id);
              }}
            >
              <path
                d={path}
                fill="none"
                stroke={down ? 'var(--error)' : h ? 'url(#graph-accent)' : 'var(--border)'}
                strokeWidth={selectedLink === l.id ? 4 : active ? 2.4 : 1.4 + Math.min(weight, 6) * 0.25}
                strokeDasharray={active ? '7 7' : undefined}
                className={active && !down ? 'flow' : undefined}
              />
              <text x={mx} y={(y1 + y2) / 2 - 6} textAnchor="middle" className="graph-label">
                {t('topology.graph_link', {
                  clients: countByLink.get(l.id) ?? 0,
                })}
                {down ? ` · ${t('topology.exit.down')}` : ''}
              </text>
              <title>
                {l.name} · {down ? h?.error : h ? `${Math.round(h.download_kbps / 1000)} Mbps` : '—'}
              </title>
            </g>
          );
        })}

        {entries.map((n, i) => (
          <NodeBox
            key={n.id}
            x={leftX}
            y={y(i)}
            w={nodeW}
            h={nodeH}
            title={n.name}
            subtitle={n.online ? t('topology.graph_online') : t('topology.graph_offline')}
            badge={n.roles.join(' · ')}
            tone={n.online ? 'ok' : 'error'}
          />
        ))}
        {exits.map((n, i) => {
          const load = assignments.filter((a) =>
            links.some((l) => l.exit_node_id === n.id && l.id === a.link_id),
          ).length;
          return (
            <NodeBox
              key={n.id}
              x={rightX}
              y={y(i)}
              w={nodeW}
              h={nodeH}
              title={n.name}
              subtitle={n.online ? t('topology.graph_exit_load', { n: load }) : t('topology.graph_offline')}
              badge={n.address}
              tone={n.online ? 'accent' : 'error'}
            />
          );
        })}
      </svg>

      <div className="graph-legend">
        <span>
          <i className="legend-line active" /> {t('topology.graph_active')}
        </span>
        <span>
          <i className="legend-line down" /> {t('topology.graph_down')}
        </span>
        <span className="muted">{t('topology.graph_hint')}</span>
      </div>
    </div>
  );
}

function NodeBox({
  x,
  y,
  w,
  h,
  title,
  subtitle,
  badge,
  tone,
}: {
  x: number;
  y: number;
  w: number;
  h: number;
  title: string;
  subtitle: string;
  badge: string;
  tone: 'ok' | 'accent' | 'error';
}) {
  return (
    <g className={`graph-node tone-${tone}`}>
      <rect x={x} y={y} width={w} height={h} rx="12" />
      <text x={x + 14} y={y + 24} className="graph-node-title">
        {title}
      </text>
      <text x={x + 14} y={y + 43} className="graph-node-sub">
        {subtitle}
      </text>
      <text x={x + w - 12} y={y + 24} textAnchor="end" className="graph-node-badge">
        {badge}
      </text>
    </g>
  );
}
