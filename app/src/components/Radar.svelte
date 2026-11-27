<script lang="ts">
  // Radar animation during a scan.
  // transform/opacity only → runs entirely on the compositor thread.
  import type { Snippet } from 'svelte';

  // tone: 'danger' for detections, 'accent' for neutral finds (e.g. network devices)
  let { active = true, paused = false, blips = 0, tone = 'danger', children }: { active?: boolean; paused?: boolean; blips?: number; tone?: 'danger' | 'accent'; children?: Snippet } = $props();

  // deterministic "random" positions for detection markers
  const pos = (i: number) => {
    const a = (i * 137.508 * Math.PI) / 180;
    // outer ring only, so the number in the centre stays readable
    const d = 31 + ((i * 53) % 13);
    return { x: 50 + Math.cos(a) * d, y: 50 + Math.sin(a) * d };
  };
  const shown = $derived(Math.min(blips, 24));
</script>

<div class="radar" class:active class:paused>
  <div class="grid"></div>
  {#if active}
    <div class="sweep"></div>
    <div class="pulse"></div>
  {/if}
  {#each { length: shown } as _, i}
    {@const p = pos(i)}
    <span class="blip {tone}" style:left="{p.x}%" style:top="{p.y}%"></span>
  {/each}
  <div class="content">{@render children?.()}</div>
</div>

<style>
  .radar {
    position: relative; width: 260px; aspect-ratio: 1; border-radius: 50%; flex: none;
    background: radial-gradient(circle, rgba(52, 245, 200, 0.07) 0%, rgba(17, 26, 46, 0.9) 62%);
    border: 1px solid var(--border-strong);
    overflow: hidden; isolation: isolate;
  }
  .grid {
    position: absolute; inset: 0; border-radius: 50%;
    background:
      radial-gradient(circle, transparent 0 32%, rgba(52, 245, 200, 0.14) 32.3% 32.8%, transparent 33% 65%, rgba(52, 245, 200, 0.12) 65.3% 65.8%, transparent 66%),
      linear-gradient(transparent calc(50% - 0.5px), rgba(52, 245, 200, 0.1) 0 calc(50% + 0.5px), transparent 0),
      linear-gradient(90deg, transparent calc(50% - 0.5px), rgba(52, 245, 200, 0.1) 0 calc(50% + 0.5px), transparent 0);
  }
  .sweep {
    position: absolute; inset: 0; border-radius: 50%;
    background: conic-gradient(from 0deg, transparent 0deg 280deg, rgba(52, 245, 200, 0.05) 300deg, rgba(52, 245, 200, 0.38) 359deg, transparent 360deg);
    animation: spin 2.6s linear infinite;
    will-change: transform;
  }
  .pulse {
    position: absolute; left: 50%; top: 50%; width: 46%; height: 46%; margin: -23% 0 0 -23%;
    border-radius: 50%; border: 1px solid rgba(52, 245, 200, 0.4);
    animation: ping 2.6s ease-out infinite;
  }
  .paused .sweep, .paused .pulse { animation-play-state: paused; opacity: 0.4; }
  .blip {
    position: absolute; width: 9px; height: 9px; margin: -4.5px; border-radius: 50%;
    background: var(--danger); box-shadow: 0 0 12px var(--danger);
    animation: pop 0.4s var(--ease) both;
  }
  .blip.accent { background: var(--accent); box-shadow: 0 0 12px var(--accent); }
  .content {
    position: absolute; left: 50%; top: 50%; width: 52%; height: 52%; transform: translate(-50%, -50%);
    border-radius: 50%; display: grid; place-content: center; text-align: center; z-index: 1;
    background: radial-gradient(circle, rgba(10, 15, 28, 0.92) 55%, rgba(10, 15, 28, 0) 72%);
  }
</style>
