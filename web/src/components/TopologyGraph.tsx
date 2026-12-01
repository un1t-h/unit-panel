import { useEffect, useMemo, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent } from 'react';
import type {
  ChainItem,
  ClientProfileLive,
  ExitHealth,
  LinkItem,
  NodeItem,
} from '../api';
import { t } from '../i18n';

type Props = {
  nodes: NodeItem[];
  links: LinkItem[];
  chains: ChainItem[];
  health: ExitHealth[];
  profiles: ClientProfileLive[];
  selectedLink?: number | null;
  onSelectLink?: (linkID: number | null) => void;
};

type GraphNode = {
  id: string;
  kind: 'entry' | 'exit' | 'client';
  label: string;
  sub: string;
  x: number;
  y: number;
  anchorX: number;
  anchorY: number;
  radius: number;
  online: boolean;
  links: number;
  clients: number;
  profileID?: number;
  linkID?: number;
  nodeID?: number;
};

type GraphEdge = {
  id: string;
  numericID?: number;
  kind: 'link' | 'client';
  link?: LinkItem;
  profile?: ClientProfileLive;
  source: string;
  target: string;
  a: GraphNode;
  b: GraphNode;
  active: boolean;
  down: boolean;
  weight: number;
  clients: number;
  rateBps: number;
  health?: ExitHealth;
};

const W = 860;
const H = 500;

type GraphView = { x: number; y: number; k: number };
// Кэш живёт до перезагрузки страницы и переживает переход между вкладками.
let cachedView: GraphView | null = null;
let cachedManual = false;

function hashJitter(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 4294967296;
}

function profileRate(p: ClientProfileLive): number {
  return Math.max(0, p.rx_bps + p.tx_bps);
}

function speedLabel(bps: number): string {
  if (!bps || bps <= 0) return '0';
  const mbps = bps / 1_000_000;
  if (mbps >= 1) return `${mbps.toFixed(mbps >= 10 ? 0 : 1)} Mbps`;
  return `${(bps / 1000).toFixed(0)} Kbps`;
}

function fitView(nodes: GraphNode[]): GraphView {
  if (nodes.length === 0) return { x: 0, y: 0, k: 1 };
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const n of nodes) {
    minX = Math.min(minX, n.x - n.radius - 30);
    maxX = Math.max(maxX, n.x + n.radius + 110);
    minY = Math.min(minY, n.y - n.radius - 24);
    maxY = Math.max(maxY, n.y + n.radius + 58);
  }
  const width = Math.max(1, maxX - minX);
  const height = Math.max(1, maxY - minY);
  const k = Math.min(1.9, Math.max(0.35, Math.min((W - 60) / width, (H - 50) / height)));
  return {
    k,
    x: W / 2 - ((minX + maxX) / 2) * k,
    y: H / 2 - ((minY + maxY) / 2) * k,
  };
}

function buildGraph(
  nodes: NodeItem[],
  links: LinkItem[],
  profiles: ClientProfileLive[],
): { nodes: GraphNode[]; edges: Omit<GraphEdge, 'a' | 'b'>[] } {
  const entries = nodes.filter((n) => links.some((l) => l.entry_node_id === n.id));
  const exits = nodes.filter((n) => links.some((l) => l.exit_node_id === n.id));
  const online = profiles.filter((p) => p.online);
  const linkByID = new Map(links.map((l) => [l.id, l]));
  const graphNodes: GraphNode[] = [];
  const add = (node: NodeItem, kind: 'entry' | 'exit', index: number, total: number) => {
    const linkCount = links.filter((l) =>
      kind === 'entry' ? l.entry_node_id === node.id : l.exit_node_id === node.id,
    ).length;
    const clients = kind === 'entry'
      ? online.filter((p) => p.node_id === node.id).length
      : online.filter((p) => {
          const l = linkByID.get(p.link_id);
          return l?.exit_node_id === node.id;
        }).length;
    const spread = total <= 1 ? 0 : (index - (total - 1) / 2) * 150;
    const jitter = hashJitter(`${kind}:${node.id}`) * 34 - 17;
    const anchorX = kind === 'entry' ? 96 : 330 + index * 150;
    const anchorY = H / 2 + spread;
    graphNodes.push({
      id: `${kind}:${node.id}`,
      kind,
      label: node.name,
      sub: kind === 'entry' ? node.roles.join(' · ') : node.address,
      x: anchorX + jitter,
      y: anchorY + jitter,
      anchorX,
      anchorY,
      radius: kind === 'entry' ? 18 + Math.min(12, linkCount * 3) : 21 + Math.min(17, clients * 1.7 + linkCount * 1.8),
      online: node.online,
      links: linkCount,
      clients,
      nodeID: node.id,
    });
  };
  entries.forEach((n, i) => add(n, 'entry', i, entries.length));
  exits.forEach((n, i) => add(n, 'exit', i, exits.length));

  const nodeByID = new Map(graphNodes.map((n) => [n.id, n]));
  const edges: Omit<GraphEdge, 'a' | 'b'>[] = [];
  for (const l of links) {
    const source = `entry:${l.entry_node_id}`;
    const target = `exit:${l.exit_node_id}`;
    if (!nodeByID.has(source) || !nodeByID.has(target)) continue;
    edges.push({
      id: `link:${l.id}`,
      numericID: l.id,
      kind: 'link',
      link: l,
      source,
      target,
      active: false,
      down: false,
      weight: 1,
      clients: 0,
      rateBps: 0,
    });
  }

  // Клиенты появляются только online и всегда висят на выходе своего link.
  const byLink = new Map<number, number>();
  for (const p of online) {
    const link = linkByID.get(p.link_id);
    if (!link) continue;
    const target = `exit:${link.exit_node_id}`;
    const exitNode = nodeByID.get(target);
    if (!exitNode) continue;
    const idx = byLink.get(link.id) ?? 0;
    byLink.set(link.id, idx + 1);
    const ring = Math.floor(idx / 4);
    const slot = idx % 4;
    const anchorX = (exitNode.anchorX ?? exitNode.x) + 135 + ring * 82;
    const anchorY = (exitNode.anchorY ?? exitNode.y) + (slot - 1.5) * 64;
    graphNodes.push({
      id: `client:${p.profile_id}`,
      kind: 'client',
      label: p.label || p.client_name,
      sub: p.address,
      x: anchorX + (hashJitter(`px:${p.profile_id}`) * 18 - 9),
      y: anchorY + (hashJitter(`py:${p.profile_id}`) * 18 - 9),
      anchorX,
      anchorY,
      radius: 6.5 + Math.min(7, Math.log10(1 + profileRate(p)) * 1.9),
      online: true,
      links: 1,
      clients: 1,
      profileID: p.profile_id,
      linkID: p.link_id,
      nodeID: p.node_id,
    });
    const clientNode = graphNodes[graphNodes.length - 1]!;
    nodeByID.set(clientNode.id, clientNode);
    edges.push({
      id: `client:${p.profile_id}`,
      kind: 'client',
      profile: p,
      link,
      source: `client:${p.profile_id}`,
      target,
      active: false,
      down: false,
      weight: 1,
      clients: 1,
      rateBps: profileRate(p),
    });
  }

  // Force-симуляция: клиенты притягиваются к своему выходу, выходы — к входу.
  for (let tick = 0; tick < 220; tick++) {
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
        const force = (a.kind === 'client' || b.kind === 'client' ? 7000 : 24000) / (dist * dist);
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
      const target = e.kind === 'client' ? 115 : 340;
      const force = (dist - target) * (e.kind === 'client' ? 0.03 : 0.011);
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      a.x += fx;
      a.y += fy;
      b.x -= fx;
      b.y -= fy;
    }
    for (const n of graphNodes) {
      n.x += (n.anchorX - n.x) * 0.018;
      n.y += (n.anchorY - n.y) * 0.008;
      n.x = Math.max(45, n.x);
      n.y = Math.max(45, Math.min(H - 45, n.y));
    }
  }
  return { nodes: graphNodes, edges };
}

export default function TopologyGraph({
  nodes,
  links,
  chains,
  health,
  profiles,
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
      profiles.filter((p) => p.online).map((p) => `${p.profile_id}:${p.link_id}`).join('|'),
    [links, nodes, profiles],
  );
  const layout = useMemo(
    () => buildGraph(nodes, links, profiles.filter((p) => p.online)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [signature],
  );
  const [graphNodes, setGraphNodes] = useState<GraphNode[]>(layout.nodes);
  const nodesRef = useRef(graphNodes);
  const [hover, setHover] = useState<string | null>(null);
  const [focus, setFocus] = useState<string | null>(null);
  const [detail, setDetail] = useState<{ kind: 'node'; id: string } | { kind: 'link'; id: number } | null>(null);
  const [view, setView] = useState<GraphView>(() => cachedView ?? { x: 0, y: 0, k: 0 });
  const manualView = useRef(cachedManual);
  const drag = useRef<{ id: string; dx: number; dy: number } | null>(null);
  const pan = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const viewAnim = useRef<number | null>(null);
  const layoutAnim = useRef<number | null>(null);

  useEffect(() => {
    nodesRef.current = graphNodes;
  }, [graphNodes]);

  // Авто-масштаб по крайним узлам, пока пользователь не задал масштаб вручную.
  useEffect(() => {
    if (manualView.current) return;
    const fit = fitView(layout.nodes);
    cachedView = fit;
    setView(fit);
  }, [layout.nodes]);

  // Плавно переводим узлы в новые позиции при появлении/перепривязке клиентов.
  useEffect(() => {
    const from = nodesRef.current;
    const to = layout.nodes;
    if (layoutAnim.current) cancelAnimationFrame(layoutAnim.current);
    const started = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - started) / 420);
      const ease = 1 - Math.pow(1 - p, 3);
      setGraphNodes(
        to.map((n) => {
          const prev = from.find((x) => x.id === n.id);
          return prev
            ? { ...n, x: prev.x + (n.x - prev.x) * ease, y: prev.y + (n.y - prev.y) * ease }
            : n;
        }),
      );
      if (p < 1) layoutAnim.current = requestAnimationFrame(tick);
    };
    layoutAnim.current = requestAnimationFrame(tick);
    return () => {
      if (layoutAnim.current) cancelAnimationFrame(layoutAnim.current);
    };
  }, [layout.nodes]);

  const edges = useMemo(() => {
    const byID = new Map(graphNodes.map((n) => [n.id, n]));
    const healthByLink = new Map(health.map((h) => [h.link_id, h]));
    const current = new Map(profiles.map((p) => [p.profile_id, p]));
    const out: GraphEdge[] = [];
    for (const e of layout.edges) {
      const a = byID.get(e.source);
      const b = byID.get(e.target);
      if (!a || !b) continue;
      const h = e.link ? healthByLink.get(e.link.id) : undefined;
      const linkProfiles = e.link ? profiles.filter((p) => p.online && p.link_id === e.link!.id) : [];
      out.push({
        ...e,
        a,
        b,
        active: e.link ? activeLinks.has(e.link.id) : false,
        down: !!h?.error,
        weight: e.link ? (weights.get(e.link.id) ?? 1) : 1,
        clients: linkProfiles.length,
        rateBps: e.kind === 'client'
          ? profileRate(current.get(e.profile!.profile_id) ?? e.profile!)
          : linkProfiles.reduce((sum, p) => sum + profileRate(p), 0),
        health: h,
      });
    }
    return out;
  }, [graphNodes, layout.edges, health, profiles, activeLinks, weights]);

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

  const animateView = (target: { x: number; y: number; k: number }) => {
    if (viewAnim.current) cancelAnimationFrame(viewAnim.current);
    const from = view;
    const started = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - started) / 380);
      const ease = 1 - Math.pow(1 - p, 3);
      setView({
        x: from.x + (target.x - from.x) * ease,
        y: from.y + (target.y - from.y) * ease,
        k: from.k + (target.k - from.k) * ease,
      });
      if (p < 1) viewAnim.current = requestAnimationFrame(tick);
    };
    viewAnim.current = requestAnimationFrame(tick);
  };

  const focusNode = (n: GraphNode) => {
    setFocus(n.id);
    setDetail({ kind: 'node', id: n.id });
    onSelectLink?.(null);
    const k = 1.65;
    // Оставляем выбранный узел вне всплывающей карточки.
    const targetX = (n.x > W / 2 ? W * 0.7 : W * 0.3);
    animateView({ x: targetX - n.x * k, y: H / 2 - n.y * k, k });
  };

  const focusLink = (e: GraphEdge) => {
    if (!e.link) return;
    setFocus(null);
    setDetail({ kind: 'link', id: e.link.id });
    onSelectLink?.(e.link.id);
    const mx = (e.a.x + e.b.x) / 2;
    const my = (e.a.y + e.b.y) / 2;
    const k = 1.35;
    const targetX = (mx > W / 2 ? W * 0.7 : W * 0.3);
    animateView({ x: targetX - mx * k, y: H / 2 - my * k, k });
  };

  const resetView = () => {
    setFocus(null);
    setDetail(null);
    onSelectLink?.(null);
    manualView.current = false;
    cachedManual = false;
    cachedView = null;
    animateView(fitView(graphNodes));
  };

  const zoomBy = (factor: number) => {
    const k = Math.max(0.4, Math.min(2.8, (view.k || 1) * factor));
    const target = { ...view, k };
    manualView.current = true;
    cachedManual = true;
    cachedView = target;
    animateView(target);
  };

  const startPan = (e: ReactPointerEvent<SVGSVGElement>) => {
    if (drag.current) return;
    pan.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      /* pointer capture не обязателен */
    }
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
    manualView.current = true;
    cachedManual = true;
    setView((v) => {
      const next = { ...v, x: panning.vx + dx, y: panning.vy + dy };
      cachedView = next;
      return next;
    });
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
  };

  const nodeSpeed = (n: GraphNode): number => {
    if (n.kind === 'client') {
      const p = profiles.find((x) => x.profile_id === n.profileID);
      return p ? profileRate(p) : 0;
    }
    if (n.kind === 'entry') {
      return profiles.filter((p) => p.online && p.node_id === n.nodeID).reduce((s, p) => s + profileRate(p), 0);
    }
    const exitLinks = new Set(links.filter((l) => l.exit_node_id === n.nodeID).map((l) => l.id));
    return profiles.filter((p) => p.online && exitLinks.has(p.link_id)).reduce((s, p) => s + profileRate(p), 0);
  };

  const detailNode = detail?.kind === 'node' ? graphNodes.find((n) => n.id === detail.id) : undefined;
  const detailLink = detail?.kind === 'link' ? edges.find((e) => e.link?.id === detail.id) : undefined;
  const popoverSide = detailNode
    ? detailNode.x > W / 2 ? 'left' : 'right'
    : detailLink && (detailLink.a.x + detailLink.b.x) / 2 > W / 2
      ? 'left'
      : 'right';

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
            onClick={() => zoomBy(1.18)}
            aria-label={t('topology.graph_zoom_in')}
          >
            +
          </button>
          <button
            className="ghost small"
            onClick={() => zoomBy(1 / 1.18)}
            aria-label={t('topology.graph_zoom_out')}
          >
            −
          </button>
          <button className="ghost small" onClick={resetView}>
            {t('topology.graph_reset')}
          </button>
        </div>
      </div>

      {detailNode && (
        <GraphPopover title={detailNode.label} side={popoverSide} onClose={resetView}>
          {detailNode.kind === 'client' ? (
            <ClientDetails
              profile={profiles.find((p) => p.profile_id === detailNode.profileID)}
              link={links.find((l) => l.id === detailNode.linkID)}
            />
          ) : (
            <NodeDetails
              node={detailNode}
              nodes={nodes}
              links={links}
              health={health}
              speed={nodeSpeed(detailNode)}
            />
          )}
        </GraphPopover>
      )}
      {detailLink && detailLink.link && (
        <GraphPopover title={detailLink.link.name} side={popoverSide} onClose={resetView}>
          <LinkDetails edge={detailLink} clients={detailLink.clients} />
        </GraphPopover>
      )}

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
        onClick={(e) => {
          if (e.target === e.currentTarget) resetView();
        }}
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
          <radialGradient id="client-fill" cx="35%" cy="30%" r="80%">
            <stop offset="0%" stopColor="#eef4ff" />
            <stop offset="60%" stopColor="#a9bddb" />
            <stop offset="100%" stopColor="#667894" />
          </radialGradient>
        </defs>
        <rect
          width={W}
          height={H}
          fill="transparent"
          onClick={(e) => {
            e.stopPropagation();
            resetView();
          }}
        />
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {edges.map((e) => {
            const dim =
              (connected && !connected.has(e.source) && !connected.has(e.target)) ||
              (selectedLink !== null && selectedLink !== undefined && e.kind === 'link' && selectedLink !== e.link?.id);
            const stroke = e.down
              ? '#ef6c75'
              : selectedLink !== null && e.kind === 'link' && selectedLink === e.link?.id
                ? '#d8e8ff'
                : e.kind === 'client'
                  ? '#8195b0'
                  : e.active
                    ? '#4895ef'
                    : '#58657a';
            const mx = (e.a.x + e.b.x) / 2;
            const my = (e.a.y + e.b.y) / 2 + (e.kind === 'link' ? 12 : 0);
            const rate = e.rateBps;
            return (
              <g
                key={e.id}
                className={`obsidian-edge ${e.kind}`}
                opacity={dim ? 0.1 : e.kind === 'client' ? 0.55 : 0.62}
                onClick={(ev) => {
                  ev.stopPropagation();
                  if (e.kind === 'link') focusLink(e);
                }}
                onPointerDown={(ev) => ev.stopPropagation()}
              >
                <path
                  d={`M ${e.a.x} ${e.a.y} Q ${mx} ${my} ${e.b.x} ${e.b.y}`}
                  fill="none"
                  stroke="transparent"
                  strokeWidth={e.kind === 'client' ? 14 : 22}
                  pointerEvents="stroke"
                />
                <path
                  d={`M ${e.a.x} ${e.a.y} Q ${mx} ${my} ${e.b.x} ${e.b.y}`}
                  fill="none"
                  pointerEvents="none"
                  stroke={stroke}
                  strokeWidth={e.kind === 'client' ? 0.9 : e.active ? 2.4 : 1.2 + Math.min(3, e.weight * 0.3)}
                  strokeDasharray={e.kind === 'client' ? '2 4' : e.active ? '7 7' : undefined}
                  className={e.kind === 'client' && rate > 0 ? 'obsidian-flow' : e.active && !e.down ? 'obsidian-flow' : undefined}
                />
                {e.kind === 'link' && (
                  <text x={mx} y={my - 7} textAnchor="middle" className="graph-edge-label">
                    {rate > 0 ? speedLabel(rate) : e.health ? `${Math.round(e.health.download_kbps / 1000)} Mbps` : '—'}
                  </text>
                )}
                <title>
                  {e.kind === 'client'
                    ? `${e.profile?.client_name} · ${speedLabel(rate)}`
                    : `${e.link?.name} · ${t('topology.graph_link', { clients: e.clients })} · ${speedLabel(rate)}`}
                </title>
              </g>
            );
          })}
          {graphNodes.map((n) => {
            const dim = connected ? !connected.has(n.id) : false;
            const speed = nodeSpeed(n);
            const down = n.kind === 'exit' && edges.some((e) => e.kind === 'link' && e.target === n.id && e.down);
            const fill = n.kind === 'exit'
              ? down ? 'url(#exit-down)' : 'url(#exit-fill)'
              : n.kind === 'entry' ? 'url(#entry-fill)' : 'url(#client-fill)';
            return (
              <g
                key={n.id}
                className={`obsidian-node ${n.kind} ${n.online ? '' : 'offline'} ${focus === n.id ? 'focused' : ''}`}
                opacity={dim ? 0.16 : 1}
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
                  focusNode(n);
                }}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    focusNode(n);
                  }
                }}
              >
                <circle className="node-halo" r={n.radius + (n.kind === 'client' ? 8 : 15)} fill={fill} opacity="0.09" />
                {focus === n.id && <circle className="node-focus-ring" r={n.radius + 7} fill="none" />}
                <circle r={n.radius} fill={fill} filter="url(#node-glow)" className="node-core" />
                <circle r={n.radius} fill="none" stroke="#dfe8f5" strokeOpacity="0.35" />
                <text y={n.radius + (n.kind === 'client' ? 14 : 19)} textAnchor="middle" className="obsidian-label">
                  {n.label}
                </text>
                <text y={n.radius + (n.kind === 'client' ? 25 : 33)} textAnchor="middle" className="obsidian-sub">
                  {speedLabel(speed)}
                  {n.kind === 'client' ? '' : ` · ${t('topology.graph_exit_load', { n: n.clients })}`}
                </text>
                <title>
                  {n.kind} · {n.label} · {speedLabel(speed)}
                </title>
              </g>
            );
          })}
        </g>
      </svg>

      <div className="obsidian-legend">
        <span><i className="legend-node entry" /> {t('topology.graph_entry')}</span>
        <span><i className="legend-node exit" /> {t('topology.graph_exit')}</span>
        <span><i className="legend-node client" /> {t('topology.graph_client')}</span>
        <span><i className="legend-line active" /> {t('topology.graph_active')}</span>
        <span><i className="legend-line down" /> {t('topology.graph_down')}</span>
        <span className="muted">{t('topology.graph_obsidian_hint')}</span>
      </div>
    </div>
  );
}

function GraphPopover({
  title,
  side,
  onClose,
  children,
}: {
  title: string;
  side: 'left' | 'right';
  onClose: () => void;
  children: React.ReactNode;
}) {
  return (
    <div className={`graph-popover ${side}`} onClick={(e) => e.stopPropagation()}>
      <div className="row between">
        <strong>{title}</strong>
        <button className="ghost small" onClick={onClose} aria-label={t('app.close')}>
          ✕
        </button>
      </div>
      {children}
    </div>
  );
}

function NodeDetails({
  node,
  nodes,
  links,
  health,
  speed,
}: {
  node: GraphNode;
  nodes: NodeItem[];
  links: LinkItem[];
  health: ExitHealth[];
  speed: number;
}) {
  const src = nodes.find((n) => n.id === node.nodeID);
  const related = links.filter((l) =>
    node.kind === 'entry' ? l.entry_node_id === node.nodeID : l.exit_node_id === node.nodeID,
  );
  const relatedHealth = related.map((l) => health.find((h) => h.link_id === l.id)).filter(Boolean) as ExitHealth[];
  return (
    <div className="graph-detail-list">
      <div><span>{t('topology.graph_type')}</span><strong>{node.kind === 'entry' ? t('topology.graph_entry') : t('topology.graph_exit')}</strong></div>
      <div><span>{t('topology.graph_state')}</span><strong>{node.online ? t('topology.graph_online') : t('topology.graph_offline')}</strong></div>
      {src && <div><span>{t('topology.graph_address')}</span><strong className="mono">{src.address}</strong></div>}
      <div><span>{t('topology.graph_speed')}</span><strong>{speedLabel(speed)}</strong></div>
      <div><span>{t('topology.graph_clients')}</span><strong>{node.clients}</strong></div>
      <div><span>{t('topology.graph_links')}</span><strong>{related.length}</strong></div>
      {relatedHealth[0] && (
        <>
          <div><span>{t('topology.graph_probe')}</span><strong>{Math.round(relatedHealth[0].download_kbps / 1000)} Mbps · {relatedHealth[0].rtt_ms} ms</strong></div>
          <div><span>CPU / load</span><strong>{Math.round(relatedHealth[0].cpu_percent)}% · {relatedHealth[0].load1.toFixed(2)}</strong></div>
        </>
      )}
    </div>
  );
}

function ClientDetails({ profile, link }: { profile?: ClientProfileLive; link?: LinkItem }) {
  if (!profile) return <p className="muted">{t('topology.graph_client_gone')}</p>;
  return (
    <div className="graph-detail-list">
      <div><span>{t('clients.name')}</span><strong>{profile.client_name}</strong></div>
      {profile.label && <div><span>{t('clients.profile_label')}</span><strong>{profile.label}</strong></div>}
      <div><span>{t('topology.graph_address')}</span><strong className="mono">{profile.address}</strong></div>
      {link && <div><span>{t('clients.exit')}</span><strong>{link.name} → {link.exit_name}</strong></div>}
      <div><span>{t('topology.graph_state')}</span><strong>{profile.online ? t('stats.online_now') : t('stats.offline_now')}</strong></div>
      <div><span>{t('topology.graph_speed')}</span><strong>{speedLabel(profileRate(profile))}</strong></div>
      <div><span>RX / TX</span><strong>{speedLabel(profile.rx_bps)} / {speedLabel(profile.tx_bps)}</strong></div>
      {profile.last_handshake && (
        <div><span>{t('stats.handshake')}</span><strong>{new Date(profile.last_handshake).toLocaleString()}</strong></div>
      )}
    </div>
  );
}

function LinkDetails({ edge, clients }: { edge: GraphEdge; clients: number }) {
  const l = edge.link!;
  return (
    <div className="graph-detail-list">
      <div><span>{t('topology.graph_path')}</span><strong>{l.entry_name} → {l.exit_name}</strong></div>
      <div><span>{t('topology.graph_state')}</span><strong>{edge.down ? t('topology.exit.down') : l.state}</strong></div>
      <div><span>{t('topology.graph_speed')}</span><strong>{speedLabel(edge.rateBps)}</strong></div>
      <div><span>{t('topology.graph_clients')}</span><strong>{clients}</strong></div>
      <div><span>{t('topology.graph_weight')}</span><strong>{edge.weight}</strong></div>
      {edge.health && (
        <>
          <div><span>{t('topology.graph_probe')}</span><strong>{Math.round(edge.health.download_kbps / 1000)} Mbps · {edge.health.rtt_ms} ms</strong></div>
          <div><span>CPU / load</span><strong>{Math.round(edge.health.cpu_percent)}% · {edge.health.load1.toFixed(2)}</strong></div>
        </>
      )}
      <div><span>{t('topology.graph_endpoint')}</span><strong className="mono">{l.endpoint}</strong></div>
      {edge.down && <p className="error small">{edge.health?.error}</p>}
    </div>
  );
}
