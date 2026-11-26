<script lang="ts">
  import Icon from '../lib/Icon.svelte';
  import ScoreRing from '../components/ScoreRing.svelte';
  import { app, runAudit } from '../lib/store.svelte';
  import { dateTime, severityLabel } from '../lib/format';
  import type { Finding } from '../lib/api';

  let filter = $state<'issues' | 'all' | 'pass'>('issues');

  const r = $derived(app.audit.report);
  const counts = $derived({
    fail: r?.findings.filter((f) => f.status === 'fail').length ?? 0,
    warn: r?.findings.filter((f) => f.status === 'warn').length ?? 0,
    pass: r?.findings.filter((f) => f.status === 'pass').length ?? 0,
  });
  const list = $derived(
    (r?.findings ?? []).filter((f) =>
      filter === 'all' ? true : filter === 'pass' ? f.status === 'pass' : f.status === 'fail' || f.status === 'warn',
    ),
  );

  const statusIcon: Record<Finding['status'], string> = { pass: 'check', fail: 'x', warn: 'alert', info: 'info' };
</script>

<header class="row between head">
  <div>
    <h1>Schwachstellen</h1>
    <p class="muted">Unsichere Einstellungen, veraltete Software und offene Angriffsflächen</p>
  </div>
  <button class="btn primary" onclick={runAudit} disabled={app.audit.running}>
    {#if app.audit.running}<span class="spinner"></span> Prüfe …{:else}<Icon name="refresh" /> {r ? 'Erneut prüfen' : 'Jetzt prüfen'}{/if}
  </button>
</header>

{#if !r}
  <section class="card empty enter">
    <div class="empty-ico" class:busy={app.audit.running}><Icon name="audit" size={34} /></div>
    <h2>System noch nicht geprüft</h2>
    <p class="muted">Die Prüfung liest nur Einstellungen aus, ändert nichts und dauert meist unter einer Sekunde.</p>
    <button class="btn primary lg" onclick={runAudit} disabled={app.audit.running}><Icon name="play" /> Prüfung starten</button>
  </section>
{:else}
  <section class="card summary">
    <ScoreRing score={r.score} size={150} />
    <div class="counts">
      <div class="cnt fail"><strong>{counts.fail}</strong><span>Schwachstellen</span></div>
      <div class="cnt warn"><strong>{counts.warn}</strong><span>Empfehlungen</span></div>
      <div class="cnt pass"><strong>{counts.pass}</strong><span>Bestanden</span></div>
    </div>
    <p class="faint small meta">Geprüft {dateTime(r.timestamp_unix)} · {r.duration_ms} ms · {r.platform}</p>
  </section>

  <div class="row between toolbar">
    <div class="seg">
      <button class:on={filter === 'issues'} onclick={() => (filter = 'issues')}>Handlungsbedarf ({counts.fail + counts.warn})</button>
      <button class:on={filter === 'pass'} onclick={() => (filter = 'pass')}>Bestanden ({counts.pass})</button>
      <button class:on={filter === 'all'} onclick={() => (filter = 'all')}>Alle</button>
    </div>
  </div>

  {#key filter + r.timestamp_unix}
    <ul class="findings stagger">
      {#each list as f, i (f.id)}
        <li class="card finding {f.status}" style="--i:{i}">
          <details open={f.status === 'fail'}>
            <summary>
              <span class="st"><Icon name={statusIcon[f.status]} size={16} stroke={2.6} /></span>
              <span class="ttl">{f.title}</span>
              <span class="chip neutral">{f.category}</span>
              {#if f.status !== 'pass' && f.status !== 'info'}<span class="chip {f.severity}">{severityLabel[f.severity]}</span>{/if}
            </summary>
            <div class="body">
              <p class="muted selectable">{f.detail}</p>
              {#if f.remediation && f.status !== 'pass'}
                <p class="fix selectable"><strong>Behebung:</strong> {f.remediation}</p>
              {/if}
            </div>
          </details>
        </li>
      {:else}
        <li class="card none"><Icon name="check" /> Nichts zu tun – alles in Ordnung.</li>
      {/each}
    </ul>
  {/key}
{/if}

<style>
  .head { margin-bottom: 22px; }
  .empty { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 12px; padding: 50px; }
  .empty-ico { width: 72px; height: 72px; border-radius: 22px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); margin-bottom: 6px; }
  .empty-ico.busy { animation: pop 0.6s var(--ease) infinite alternate; }

  .summary { display: flex; align-items: center; gap: 40px; flex-wrap: wrap; position: relative; }
  .counts { display: flex; gap: 14px; flex: 1; }
  .cnt { flex: 1; padding: 16px 18px; border-radius: 12px; background: var(--bg-2); border: 1px solid var(--border); display: flex; flex-direction: column; }
  .cnt strong { font-size: 30px; line-height: 1.1; }
  .cnt span { color: var(--text-2); font-size: 12.5px; font-weight: 600; }
  .cnt.fail strong { color: var(--danger); }
  .cnt.warn strong { color: var(--warn); }
  .cnt.pass strong { color: var(--ok); }
  .meta { position: absolute; right: 20px; top: 14px; }

  .toolbar { margin: 20px 0 12px; }
  .findings { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 10px; }
  .finding { padding: 0; overflow: hidden; border-left: 3px solid var(--border-strong); }
  .finding.fail { border-left-color: var(--danger); }
  .finding.warn { border-left-color: var(--warn); }
  .finding.pass { border-left-color: var(--ok); }
  .finding.info { border-left-color: var(--info); }
  summary { display: flex; align-items: center; gap: 12px; padding: 14px 18px; cursor: pointer; list-style: none; }
  summary::-webkit-details-marker { display: none; }
  summary:hover { background: var(--surface-2); }
  .st { width: 26px; height: 26px; border-radius: 8px; display: grid; place-items: center; flex: none; }
  .fail .st { background: var(--danger-soft); color: var(--danger); }
  .warn .st { background: var(--warn-soft); color: var(--warn); }
  .pass .st { background: var(--ok-soft); color: var(--ok); }
  .info .st { background: var(--info-soft); color: var(--info); }
  .ttl { flex: 1; font-weight: 600; }
  .body { padding: 0 18px 16px 56px; display: flex; flex-direction: column; gap: 8px; animation: enter 0.25s var(--ease); }
  .fix { background: var(--bg-2); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px; color: var(--text-2); }
  .fix strong { color: var(--accent); }
  .none { display: flex; gap: 10px; align-items: center; color: var(--ok); }
</style>
