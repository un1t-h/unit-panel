import { useEffect, useMemo, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, WheelEvent as ReactWheelEvent } from 'react';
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

type GraphNode = {
  id: string;
  kind: 'entry' | 'exit';
  label: string;
  sub: string;
  x: number;
  y: number;
  radius: number;
  online: boolean;
  links: number;
  clients: number;
};

type GraphEdge = {
  id: number;
  link: LinkItem;
  source: string;
  target: string;
  active: boolean;
  down: boolean;
  weight: number;
  clients: number;
  health?: ExitHealth;
};

const W = 780;
const H = 430;

function hashJitter(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 4294967296;
}

function buildGraph(
  nodes: NodeItem[],
  links: LinkItem[],
  health: ExitHealth[],
  assignments: ClientExit[],
  activeLinks: Set<number>,
  weights: Map<number, number>,
): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const healthByLink = new Map(health.map((h) => [h.link_id, h]));
  const countByLink = new Map<number, number>();
  for (const a of assignments) countByLink.set(a.link_id, (countByLink.get(a.link_id) ?? 0) + 1);

  const entries = nodes.filter((n) => links.some((l) => l.entry_node_id === n.id));
  const exits = nodes.filter((n) => links.some((l) => l.exit_node_id === n.id));
  const graphNodes: GraphNode[] = [];
  const add = (node: NodeItem, kind: 'entry' | 'exit', index: number, total: number) => {
    const linkCount = links.filter((l) =>
      kind === 'entry' ? l.entry_node_id === node.id : l.exit_node_id === node.id,
    ).length;
    const clients = links
      .filter((l) => kind === 'entry' ? l.entry_node_id === node.id : l.exit_node_id === node.id)
      .reduce((n, l) => n + (countByLink.get(l.id) ?? 0), 0);
    const jitter = hashJitter(`${kind}:${node.id}`) * 50 - 25;
    const spread = total <= 1 ? 0 : (index - (total - 1) / 2) * 130;
    graphNodes.push({
      id: `${kind}:${node.id}`,
      kind,
      label: node.name,
      sub: kind === 'entry' ? node.roles.join(' · ') : node.address,
      x: (kind === 'entry' ? W * 0.25 : W * 0.75) + jitter * 0.4,
      y: H / 2 + spread + jitter,
      radius: kind === 'entry' ? 20 + Math.min(14, linkCount * 3.2) : 24 + Math.min(20, clients * 1.8 + linkCount * 2.2),
      online: node.online,
      links: linkCount,
      clients,
    });
  };
  entries.forEach((n, i) => add(n, 'entry', i, entries.length));
  exits.forEach((n, i) => add(n, 'exit', i, exits.length));

  const nodeByID = new Map(graphNodes.map((n) => [n.id, n]));
  const edges: GraphEdge[] = [];
  for (const l of links) {
    const source = `entry:${l.entry_node_id}`;
    const target = `exit:${l.exit_node_id}`;
    if (!nodeByID.has(source) || !nodeByID.has(target)) continue;
    const h = healthByLink.get(l.id);
    edges.push({
      id: l.id,
      link: l,
      source,
      target,
      active: activeLinks.has(l.id),
      down: !!h?.error,
      weight: weights.get(l.id) ?? 1,
      clients: countByLink.get(l.id) ?? 0,
      health: h,
    });
  }

  // Простая force-симуляция: отталкивание узлов, пружины связей и гравитация.
  for (let tick = 0; tick < 260; tick++) {
    for (let i = 0; i < graphNodes.length; i++) {
      for (let j = i + 1; j < graphNodes.length; j++) {
        const a = graphNodes[i]!;
        const b = graphNodes[j]!;
        let dx = b.x - a.x;
        let dy = b.y - a.y;
        let dist = Math.hypot(dx, dy);
        if (dist < 1) {
          dx = 1;
          dy = 1;
          dist = 1.414;
        }
        const force = 30000 / (dist * dist);
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        a.x -= fx;
        a.y -= fy;
        b.x += fx;
        b.y += fy;
      }
    }
    for (const e of edges) {
      const a = nodeByID.get(e.source)!;
      const b = nodeByID.get(e.target)!;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.max(1, Math.hypot(dx, dy));
      const force = (dist - 330) * 0.012;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      a.x += fx;
      a.y += fy;
      b.x -= fx;
      b.y -= fy;
    }
    for (const n of graphNodes) {
      n.x += (W / 2 - n.x) * 0.0009;
      n.y += (H / 2 - n.y) * 0.0009;
      n.x = Math.max(60, Math.min(W - 60, n.x));
      n.y = Math.max(50, Math.min(H - 40, n.y));
    }
  }
  return { nodes: graphNodes, edges };
}

export default function TopologyGraph({
  nodes,
  links,
  chains,
  health,
  assignments,
  selectedLink,
  onSelectLink,
}: Props) {
  const activeLinks = useMemo(
    () => new Set(chains.filter((c) => c.active).flatMap((c) => c.links)),
    [chains],
  );
  const weights = useMemo(
    () => new Map(chains.flatMap((c) => c.link_meta ?? []).map((m) => [m.link_id, m.weight])),
    [chains],
  );
  const signature = useMemo(
    () =>
      links.map((l) => `${l.id}:${l.entry_node_id}:${l.exit_node_id}`).join('|') +
      '#' +
      nodes.map((n) => `${n.id}:${n.online}`).join('|') +
      '#' +
      assignments.map((a) => `${a.link_id}`).join('|'),
    [links, nodes, assignments],
  );
  const initial = useMemo(
    () => buildGraph(nodes, links, health, assignments, activeLinks, weights),
    // layout пересчитывается только при изменении состава, не при каждом health-тике
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [signature],
  );
  const [graphNodes, setGraphNodes] = useState<GraphNode[]>(initial.nodes);
  const [hover, setHover] = useState<string | null>(null);
  const [focus, setFocus] = useState<string | null>(null);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const drag = useRef<{ id: string; dx: number; dy: number } | null>(null);
  const pan = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    setGraphNodes(initial.nodes);
    setHover(null);
    setFocus(null);
    setView({ x: 0, y: 0, k: 1 });
  }, [initial]);

  const edges = useMemo(() => {
    const byID = new Map(graphNodes.map((n) => [n.id, n]));
    const healthByLink = new Map(health.map((h) => [h.link_id, h]));
    const countByLink = new Map<number, number>();
    for (const a of assignments) countByLink.set(a.link_id, (countByLink.get(a.link_id) ?? 0) + 1);
    const out: (GraphEdge & { a: GraphNode; b: GraphNode })[] = [];
    for (const l of links) {
      const a = byID.get(`entry:${l.entry_node_id}`);
      const b = byID.get(`exit:${l.exit_node_id}`);
      if (!a || !b) continue;
      const h = healthByLink.get(l.id);
      out.push({
        id: l.id,
        link: l,
        source: a.id,
        target: b.id,
        a,
        b,
        active: activeLinks.has(l.id),
        down: !!h?.error,
        weight: weights.get(l.id) ?? 1,
        clients: countByLink.get(l.id) ?? 0,
        health: h,
      });
    }
    return out;
  }, [graphNodes, links, health, assignments, activeLinks, weights]);

  const connected = useMemo(() => {
    const id = hover ?? focus;
    if (!id) return null;
    const set = new Set<string>([id]);
    for (const e of edges) {
      if (e.source === id) set.add(e.target);
      if (e.target === id) set.add(e.source);
    }
    return set;
  }, [hover, focus, edges]);

  const toGraph = (clientX: number, clientY: number) => {
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return { x: 0, y: 0 };
    const sx = ((clientX - rect.left) / rect.width) * W;
    const sy = ((clientY - rect.top) / rect.height) * H;
    return { x: (sx - view.x) / view.k, y: (sy - view.y) / view.k };
  };

  const startPan = (e: ReactPointerEvent<SVGSVGElement>) => {
    if (drag.current) return;
    pan.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const movePan = (e: ReactPointerEvent<Element>) => {
    const dragged = drag.current;
    if (dragged) {
      const p = toGraph(e.clientX, e.clientY);
      setGraphNodes((prev) =>
        prev.map((n) =>
          n.id === dragged.id
            ? {
                ...n,
                x: Math.max(40, Math.min(W - 40, p.x - dragged.dx)),
                y: Math.max(40, Math.min(H - 40, p.y - dragged.dy)),
              }
            : n,
        ),
      );
      return;
    }
    const panning = pan.current;
    if (!panning) return;
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return;
    const dx = ((e.clientX - panning.x) / rect.width) * W;
    const dy = ((e.clientY - panning.y) / rect.height) * H;
    setView((v) => ({ ...v, x: panning.vx + dx, y: panning.vy + dy }));
  };

  const endPointer = (e: ReactPointerEvent<SVGSVGElement>) => {
    if (drag.current) drag.current = null;
    if (pan.current) {
      pan.current = null;
      try {
        e.currentTarget.releasePointerCapture(e.pointerId);
      } catch {
        /* pointer уже отпущен */
      }
    }
  };

  const startNodeDrag = (e: ReactPointerEvent<SVGGElement>, node: GraphNode) => {
    e.stopPropagation();
    const p = toGraph(e.clientX, e.clientY);
    drag.current = { id: node.id, dx: p.x - node.x, dy: p.y - node.y };
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      /* некоторые браузеры не дают capture на SVG-группе */
    }
    setFocus(node.id);
  };

  const zoom = (e: ReactWheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return;
    const px = ((e.clientX - rect.left) / rect.width) * W;
    const py = ((e.clientY - rect.top) / rect.height) * H;
    const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
    const k = Math.max(0.45, Math.min(2.6, view.k * factor));
    const gx = (px - view.x) / view.k;
    const gy = (py - view.y) / view.k;
    setView({ k, x: px - gx * k, y: py - gy * k });
  };

  if (links.length === 0) {
    return <p className="muted">{t('topology.graph_empty')}</p>;
  }

  return (
    <div className="obsidian-shell">
      <div className="obsidian-toolbar">
        <span className="muted small">
          <span className="live-dot" /> {t('topology.graph_live_hint')}
        </span>
        <div className="row gap">
          <button
            className="ghost small"
            onClick={() => setView((v) => ({ ...v, k: Math.min(2.6, v.k * 1.15) }))}
            aria-label={t('topology.graph_zoom_in')}
          >
            +
          </button>
          <button
            className="ghost small"
            onClick={() => setView((v) => ({ ...v, k: Math.max(0.45, v.k / 1.15) }))}
            aria-label={t('topology.graph_zoom_out')}
          >
            −
          </button>
          <button className="ghost small" onClick={() => setView({ x: 0, y: 0, k: 1 })}>
            {t('topology.graph_reset')}
          </button>
        </div>
      </div>
      <svg
        ref={svgRef}
        className="obsidian-graph"
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={t('topology.graph')}
        onPointerDown={startPan}
        onPointerMove={movePan}
        onPointerUp={endPointer}
        onPointerCancel={endPointer}
        onWheel={zoom}
      >
        <defs>
          <filter id="node-glow" x="-80%" y="-80%" width="260%" height="260%">
            <feGaussianBlur stdDeviation="5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <radialGradient id="entry-fill" cx="35%" cy="30%" r="80%">
            <stop offset="0%" stopColor="#9fc8ff" />
            <stop offset="55%" stopColor="#4895ef" />
            <stop offset="100%" stopColor="#245ea8" />
          </radialGradient>
          <radialGradient id="exit-fill" cx="35%" cy="30%" r="80%">
            <stop offset="0%" stopColor="#b8f5dc" />
            <stop offset="55%" stopColor="#4bc79b" />
            <stop offset="100%" stopColor="#1d7256" />
          </radialGradient>
          <radialGradient id="exit-down" cx="35%" cy="30%" r="80%">
            <stop offset="0%" stopColor="#ffb2b7" />
            <stop offset="55%" stopColor="#ef6c75" />
            <stop offset="100%" stopColor="#8e2f38" />
          </radialGradient>
        </defs>
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {edges.map((e) => {
            const dim =
              (connected && !connected.has(e.source) && !connected.has(e.target)) ||
              (selectedLink !== null && selectedLink !== undefined && selectedLink !== e.id);
            const stroke = e.down
              ? '#ef6c75'
              : selectedLink === e.id
                ? '#b9d9ff'
                : e.active
                  ? '#4895ef'
                  : '#58657a';
            const mx = (e.a.x + e.b.x) / 2;
            const my = (e.a.y + e.b.y) / 2 + 12;
            return (
              <g
                key={e.id}
                className="obsidian-edge"
                opacity={dim ? 0.12 : selectedLink === e.id ? 1 : 0.52}
                onClick={(ev) => {
                  ev.stopPropagation();
                  onSelectLink?.(e.id);
                }}
                onPointerDown={(ev) => ev.stopPropagation()}
              >
                <path
                  d={`M ${e.a.x} ${e.a.y} Q ${mx} ${my} ${e.b.x} ${e.b.y}`}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={e.active ? 2.4 : 1.2 + Math.min(3, e.weight * 0.3)}
                  strokeDasharray={e.active ? '7 7' : undefined}
                  className={e.active && !e.down ? 'obsidian-flow' : undefined}
                />
                <circle cx={mx} cy={my} r="2" fill={stroke} opacity="0.7" />
                <title>
                  {e.link.name} · {t('topology.graph_link', { clients: e.clients })}
                  {e.down ? ` · ${t('topology.exit.down')}` : e.health ? ` · ${Math.round(e.health.download_kbps / 1000)} Mbps` : ''}
                </title>
              </g>
            );
          })}
          {graphNodes.map((n) => {
            const dim = connected ? !connected.has(n.id) : false;
            const fill = n.kind === 'exit'
              ? (edges.some((e) => e.target === n.id && e.down) ? 'url(#exit-down)' : 'url(#exit-fill)')
              : 'url(#entry-fill)';
            return (
              <g
                key={n.id}
                className={`obsidian-node ${n.kind} ${n.online ? '' : 'offline'} ${focus === n.id ? 'focused' : ''}`}
                opacity={dim ? 0.18 : 1}
                transform={`translate(${n.x} ${n.y})`}
                onPointerDown={(e) => startNodeDrag(e, n)}
                onPointerMove={movePan}
                onPointerUp={(e) => {
                  drag.current = null;
                  e.stopPropagation();
                }}
                onPointerCancel={() => {
                  drag.current = null;
                }}
                onPointerEnter={() => setHover(n.id)}
                onPointerLeave={() => setHover(null)}
                onClick={(e) => {
                  e.stopPropagation();
                  setFocus(focus === n.id ? null : n.id);
                }}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') setFocus(focus === n.id ? null : n.id);
                }}
              >
                <circle r={n.radius + 16} fill={fill} opacity="0.09" />
                <circle r={n.radius} fill={fill} filter="url(#node-glow)" className="node-core" />
                <circle r={n.radius} fill="none" stroke="#dfe8f5" strokeOpacity="0.35" />
                <text y={n.radius + 20} textAnchor="middle" className="obsidian-label">
                  {n.label}
                </text>
                {(hover === n.id || focus === n.id) && (
                  <text y={n.radius + 35} textAnchor="middle" className="obsidian-sub">
                    {n.kind === 'exit' ? t('topology.graph_exit_load', { n: n.clients }) : n.sub}
                  </text>
                )}
                <title>
                  {n.kind === 'entry' ? 'entry' : 'exit'} · {n.label} · {n.online ? t('topology.graph_online') : t('topology.graph_offline')}
                </title>
              </g>
            );
          })}
        </g>
      </svg>
      <div className="obsidian-legend">
        <span><i className="legend-node entry" /> {t('topology.graph_entry')}</span>
        <span><i className="legend-node exit" /> {t('topology.graph_exit')}</span>
        <span><i className="legend-line active" /> {t('topology.graph_active')}</span>
        <span><i className="legend-line down" /> {t('topology.graph_down')}</span>
        <span className="muted">{t('topology.graph_obsidian_hint')}</span>
      </div>
    </div>
  );
}
