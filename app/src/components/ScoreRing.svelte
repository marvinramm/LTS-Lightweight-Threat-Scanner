<script lang="ts">
  // Ring mit Sicherheitswert. Animiert einmalig per stroke-dashoffset-Transition.
  import { onMount } from 'svelte';

  let { score = null, size = 180, label = 'Sicherheitswert' }: { score?: number | null; size?: number; label?: string } = $props();

  const r = 70;
  const c = 2 * Math.PI * r;
  let shown = $state(0);
  onMount(() => {
    // erst nach dem ersten Frame setzen, damit die Transition greift
    requestAnimationFrame(() => (shown = score ?? 0));
  });
  $effect(() => {
    shown = score ?? 0;
  });

  const color = $derived(score == null ? 'var(--text-3)' : score >= 85 ? 'var(--ok)' : score >= 60 ? 'var(--warn)' : 'var(--danger)');
</script>

<div class="ring" style:width="{size}px" style:height="{size}px">
  <svg viewBox="0 0 180 180" width={size} height={size}>
    <defs>
      <linearGradient id="ring-g" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color={color} />
        <stop offset="1" stop-color={color} stop-opacity="0.55" />
      </linearGradient>
    </defs>
    <circle cx="90" cy="90" r={r} fill="none" stroke="var(--surface-3)" stroke-width="12" />
    <circle
      class="value"
      cx="90" cy="90" r={r} fill="none" stroke="url(#ring-g)" stroke-width="12" stroke-linecap="round"
      stroke-dasharray={c} stroke-dashoffset={c * (1 - shown / 100)} transform="rotate(-90 90 90)"
    />
  </svg>
  <div class="center">
    <span class="num" style:color={color}>{score ?? '–'}</span>
    <span class="lbl">{size >= 170 ? label : 'Score'}</span>
  </div>
</div>

<style>
  .ring { position: relative; flex: none; }
  .value { transition: stroke-dashoffset 1.1s var(--ease); }
  .center { position: absolute; inset: 0; display: grid; place-content: center; text-align: center; }
  .num { font-size: 44px; font-weight: 700; letter-spacing: -0.03em; line-height: 1; }
  .lbl { font-size: 10px; color: var(--text-3); margin-top: 6px; text-transform: uppercase; letter-spacing: 0.06em; max-width: 72%; margin-inline: auto; line-height: 1.25; }
</style>
