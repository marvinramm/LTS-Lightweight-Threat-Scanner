<script lang="ts">
  // Live world map: animated data flows from this computer's country to the countries it talks to.
  // One <path> draws all ~3,800 land dots; only the flow lines animate (stroke-dashoffset).
  import { GRID, CENTROIDS } from '../lib/world';
  import { i18n, t } from '../lib/i18n.svelte';

  let { countries, home }: { countries: [string, number][]; home: string | null } = $props();

  const K = 2; // px per degree
  const W = 360 * K;
  const H = (GRID.latTop - (GRID.latTop - GRID.rows * GRID.step)) * K;
  const xy = (lon: number, lat: number): [number, number] => [(lon - GRID.lon0) * K, (GRID.latTop - lat) * K];

  // land dots, decoded once
  const dots = (() => {
    const bin = atob(GRID.mask);
    let d = '';
    for (let r = 0; r < GRID.rows; r++)
      for (let c = 0; c < GRID.cols; c++) {
        const i = r * GRID.cols + c;
        if (bin.charCodeAt(i >> 3) & (1 << (i & 7))) d += `M${(c + 0.5) * GRID.step * K} ${(r + 0.5) * GRID.step * K}h0`;
      }
    return d;
  })();

  const homeCode = $derived(home && CENTROIDS[home] ? home : 'DE');
  const origin = $derived(xy(...CENTROIDS[homeCode]));
  const max = $derived(Math.max(1, ...countries.map((c) => c[1])));

  const flows = $derived(
    countries
      .filter(([cc]) => CENTROIDS[cc] && cc !== homeCode)
      .slice(0, 24)
      .map(([cc, n]) => {
        const [x2, y2] = xy(...CENTROIDS[cc]);
        const [x1, y1] = origin;
        const dist = Math.hypot(x2 - x1, y2 - y1);
        // control point lifted "north" of the midpoint → a flight-path-like arc
        const cx = (x1 + x2) / 2;
        const cy = Math.min(y1, y2) - Math.min(90, dist * 0.35);
        return { cc, n, x2, y2, d: `M${x1} ${y1}Q${cx} ${cy} ${x2} ${y2}`, w: 1 + 2.5 * Math.sqrt(n / max), dur: 1.2 + dist / 260 };
      }),
  );
  const local = $derived(countries.find(([cc]) => cc === homeCode)?.[1] ?? 0);

  const names = $derived(new Intl.DisplayNames([i18n.lang], { type: 'region' }));
  const name = (cc: string) => {
    try {
      return names.of(cc) ?? cc;
    } catch {
      return cc;
    }
  };
  let hover = $state<string | null>(null);
</script>

<svg class="world" viewBox="0 0 {W} {H}" role="img" aria-label={t('World map of connections')}>
  <path class="land" d={dots} />
  {#each flows as f (f.cc)}
    <path class="flow-bg" d={f.d} stroke-width={f.w} />
    <path class="flow" class:hot={hover === f.cc} d={f.d} stroke-width={f.w} style="--dur:{f.dur}s" />
  {/each}
  {#each flows as f (f.cc)}
    <g class="dest" class:hot={hover === f.cc} role="presentation" onmouseenter={() => (hover = f.cc)} onmouseleave={() => (hover = null)}>
      <circle class="pulse" cx={f.x2} cy={f.y2} r={3 + f.w} />
      <circle class="dot" cx={f.x2} cy={f.y2} r={2 + f.w} />
      <text x={f.x2} y={f.y2 - 8 - f.w}>{f.cc}</text>
      <title>{name(f.cc)}: {f.n}</title>
    </g>
  {/each}
  <g class="home">
    <circle class="pulse" cx={origin[0]} cy={origin[1]} r="7" />
    <circle class="dot" cx={origin[0]} cy={origin[1]} r="5" />
    <text x={origin[0]} y={origin[1] + 18}>{homeCode}</text>
    <title>{name(homeCode)} ({t('you')}){local ? `: ${local}` : ''}</title>
  </g>
</svg>

<style>
  .world { width: 100%; height: auto; display: block; }
  .land { fill: none; stroke: var(--surface-3); stroke-width: 2.6; stroke-linecap: round; }
  .flow-bg { fill: none; stroke: rgba(52, 245, 200, 0.12); }
  .flow {
    fill: none; stroke: var(--accent); stroke-linecap: round; stroke-dasharray: 2 14; opacity: 0.9;
    animation: flow var(--dur) linear infinite;
  }
  .flow.hot { stroke: #fff; }
  @keyframes flow { to { stroke-dashoffset: -32; } }
  .dest .dot { fill: var(--accent); }
  .dest .pulse, .home .pulse { fill: none; stroke: var(--accent); stroke-width: 1.5; transform-box: fill-box; transform-origin: center; animation: ring 2.4s ease-out infinite; }
  .dest text { fill: var(--text-2); font: 700 11px var(--font); text-anchor: middle; pointer-events: none; }
  .dest.hot text { fill: var(--text); }
  .dest { cursor: default; }
  .home .dot { fill: var(--ok); }
  .home .pulse { stroke: var(--ok); }
  .home text { fill: var(--ok); font: 700 11px var(--font); text-anchor: middle; }
  @keyframes ring { from { transform: scale(0.8); opacity: 0.9; } to { transform: scale(2.6); opacity: 0; } }
  :global([data-motion='off']) .flow, :global([data-motion='off']) .pulse { animation: none; }
  @media (prefers-reduced-motion: reduce) { .flow, .pulse { animation: none; } }
</style>
