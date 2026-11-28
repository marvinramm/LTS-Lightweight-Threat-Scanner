<script lang="ts">
  // Map of the local network: internet → router → devices. Pure SVG, no layout work while idle.
  import { iconPaths } from '../lib/Icon.svelte';
  import { deviceKind, riskCount } from '../lib/devices';
  import { t } from '../lib/i18n.svelte';
  import type { NetDevice } from '../lib/api';

  let { devices, selected = $bindable<string | null>(null) }: { devices: NetDevice[]; selected?: string | null } = $props();

  // phones get a tighter layout so icons and names stay readable
  const mq = typeof matchMedia === 'function' ? matchMedia('(max-width: 640px)') : null;
  let compact = $state(mq?.matches ?? false);
  $effect(() => {
    const on = () => (compact = mq?.matches ?? false);
    mq?.addEventListener('change', on);
    return () => mq?.removeEventListener('change', on);
  });
  const W = $derived(compact ? 360 : 600);
  const H = $derived(compact ? 430 : 560);
  const C = $derived(compact ? { x: 180, y: 228 } : { x: 300, y: 300 });
  const INET = $derived(compact ? { x: 180, y: 36 } : { x: 300, y: 52 });
  const R0 = $derived(compact ? 108 : 140);
  const DR = $derived(compact ? 56 : 78);

  const router = $derived(devices.find((d) => d.is_gateway));
  const others = $derived(devices.filter((d) => !d.is_gateway));

  // devices on up to three rings around the router, leaving the top free for the internet node
  const nodes = $derived.by(() => {
    const n = others.length;
    const [a, b] = compact ? [8, 14] : [10, 16];
    const rings = n <= a ? [n] : n <= a + b ? [a, n - a] : [a, b, n - a - b];
    const out: { d: NetDevice; x: number; y: number }[] = [];
    let i = 0;
    rings.forEach((count, ring) => {
      const r = R0 + ring * DR;
      const from = (-90 + 34) * (Math.PI / 180);
      const span = (360 - 68) * (Math.PI / 180);
      for (let k = 0; k < count; k++, i++) {
        const a = from + (count === 1 ? span / 2 : (span * k) / (count - 1));
        out.push({ d: others[i], x: C.x + Math.cos(a) * r, y: C.y + Math.sin(a) * r * (compact ? 1 : 0.92) });
      }
    });
    return out;
  });

  const short = (s: string, n = compact ? 11 : 14) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
  const label = (d: NetDevice) => short(d.hostname?.split('.')[0] ?? (d.is_self ? t('This device') : d.ip.split('.').slice(-1)[0] === d.ip ? d.ip : '.' + d.ip.split('.').pop()));
  const tone = (d: NetDevice) => (d.is_self ? 'self' : riskCount(d) ? 'risk' : 'ok');
</script>

<svg class="map" viewBox="0 0 {W} {H}" role="img" aria-label={t('Network map')}>
  <!-- links -->
  <line class="link inet" x1={INET.x} y1={INET.y} x2={C.x} y2={C.y} />
  {#each nodes as n, i (n.d.ip)}
    <line class="link {tone(n.d)}" class:sel={selected === n.d.ip} x1={C.x} y1={C.y} x2={n.x} y2={n.y} style="--i:{i}" />
  {/each}

  <!-- internet -->
  <g class="node inet" transform="translate({INET.x} {INET.y})">
    <circle r={compact ? 19 : 24} />
    <path d={iconPaths.globe} transform="translate(-12 -12)" />
    <text y={compact ? 34 : 42}>{t('Internet')}</text>
  </g>

  <!-- router -->
  {#if router}
    <g class="node router" class:sel={selected === router.ip} transform="translate({C.x} {C.y})" role="button" tabindex="0"
      onclick={() => (selected = router.ip)} onkeydown={(e) => e.key === 'Enter' && (selected = router.ip)}>
      <circle class="halo" r={compact ? 34 : 44} />
      <circle class="base" r={compact ? 26 : 34} />
      <circle r={compact ? 26 : 34} />
      <path d={iconPaths.router} transform="translate(-12 -12)" />
      <text y={compact ? 46 : 56}>{label(router)}</text>
      {#if riskCount(router)}<circle class="badge" cx="24" cy="-24" r="10" /><text class="badge-t" x="24" y="-20">{riskCount(router)}</text>{/if}
    </g>
  {/if}

  <!-- devices -->
  {#each nodes as n, i (n.d.ip)}
    {@const k = deviceKind(n.d)}
    <g class="node dev {tone(n.d)}" class:sel={selected === n.d.ip} transform="translate({n.x} {n.y})" style="--i:{i}" role="button" tabindex="0"
      onclick={() => (selected = selected === n.d.ip ? null : n.d.ip)} onkeydown={(e) => e.key === 'Enter' && (selected = n.d.ip)}>
      <title>{n.d.hostname ?? n.d.ip} · {k.label}</title>
      <circle r={compact ? 19 : 24} />
      <path d={iconPaths[k.icon] ?? iconPaths.wifi} transform="translate(-12 -12)" />
      <text y={compact ? 34 : 42}>{label(n.d)}</text>
      {#if riskCount(n.d)}<circle class="badge" cx={compact ? 15 : 18} cy={compact ? -15 : -18} r="9" /><text class="badge-t" x={compact ? 15 : 18} y={compact ? -11.5 : -14.5}>{riskCount(n.d)}</text>{/if}
    </g>
  {/each}
</svg>

<style>
  .map { width: 100%; max-width: 640px; height: auto; display: block; margin: 0 auto; }
  .link { stroke: var(--border-strong); stroke-width: 1.5; animation: fade 0.5s var(--ease) both; animation-delay: calc(var(--i, 0) * 25ms); }
  .link.inet { stroke: var(--accent); stroke-dasharray: 5 6; opacity: 0.7; }
  .link.risk { stroke: rgba(255, 190, 80, 0.55); }
  .link.self { stroke: rgba(52, 245, 200, 0.5); }
  .link.sel { stroke: var(--accent); stroke-width: 2.5; }
  .node { cursor: pointer; animation: fade 0.4s var(--ease) both; animation-delay: calc(var(--i, 0) * 25ms); }
  .node:focus { outline: none; }
  .node circle { fill: var(--surface-2); stroke: var(--border-strong); stroke-width: 1.5; transition: stroke 0.15s; }
  .node path { fill: none; stroke: var(--text-2); stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; pointer-events: none; }
  .node text { fill: var(--text-2); font: 600 13px var(--font); text-anchor: middle; pointer-events: none; }
  .node.inet { cursor: default; }
  .node.inet circle { stroke: var(--accent); }
  .node.inet path { stroke: var(--accent); }
  .router circle { fill: var(--accent-soft); stroke: var(--accent); }
  .router .halo { fill: var(--surface); stroke: rgba(52, 245, 200, 0.25); }
  .router .base { fill: var(--surface); stroke: none; }
  .router path { stroke: var(--accent); }
  .router text { fill: var(--text); font-size: 14px; }
  .dev.risk circle { stroke: var(--warn); }
  .dev.risk path { stroke: var(--warn); }
  .dev.self circle { stroke: var(--ok); fill: var(--ok-soft); }
  .dev.self path { stroke: var(--ok); }
  .node:hover > circle:not(.badge), .node.sel > circle:not(.badge):not(.halo) { stroke: var(--accent); stroke-width: 2.5; }
  .node.sel text { fill: var(--text); }
  .badge { fill: var(--warn) !important; stroke: none !important; }
  .badge-t { fill: #1a1300 !important; font-size: 11px !important; font-weight: 800 !important; }
  @keyframes fade { from { opacity: 0; } }
</style>
