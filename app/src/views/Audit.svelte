<script lang="ts">
  import Icon from '../lib/Icon.svelte';
  import ScoreRing from '../components/ScoreRing.svelte';
  import { app, platform, runAudit, toast } from '../lib/store.svelte';
  import { dateTime, severityLabel } from '../lib/format';
  import { t } from '../lib/i18n.svelte';
  import { api, type AutostartEntry, type Finding } from '../lib/api';

  let filter = $state<'issues' | 'all' | 'pass'>('issues');
  let autostart = $state<AutostartEntry[] | null>(null);
  let loadingAutostart = $state(false);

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
  const suspiciousCount = $derived(autostart?.filter((e) => e.suspicious.length).length ?? 0);

  const statusIcon: Record<Finding['status'], string> = { pass: 'check', fail: 'x', warn: 'alert', info: 'info' };

  async function loadAutostart() {
    loadingAutostart = true;
    try {
      autostart = await api.autostart();
    } catch (e) {
      toast('error', String(e));
    } finally {
      loadingAutostart = false;
    }
  }
</script>

<header class="row between head">
  <div>
    <h1>{t('Vulnerabilities')}</h1>
    <p class="muted">{t('Insecure settings, outdated software and exposed attack surface')}</p>
  </div>
  <button class="btn primary" onclick={runAudit} disabled={app.audit.running}>
    {#if app.audit.running}<span class="spinner"></span> {t('Checking …')}{:else}<Icon name="refresh" /> {r ? t('Check again') : t('Check now')}{/if}
  </button>
</header>

{#if !r}
  <section class="card empty enter">
    <div class="empty-ico" class:busy={app.audit.running}><Icon name="audit" size={34} /></div>
    <h2>{t('System not checked yet')}</h2>
    <p class="muted">{t('The check only reads settings, changes nothing and usually takes less than a second.')}</p>
    <button class="btn primary lg" onclick={runAudit} disabled={app.audit.running}><Icon name="play" /> {t('Start check')}</button>
  </section>
{:else}
  <section class="card summary">
    <ScoreRing score={r.score} size={150} />
    <div class="counts">
      <div class="cnt fail"><strong>{counts.fail}</strong><span>{t('Vulnerabilities')}</span></div>
      <div class="cnt warn"><strong>{counts.warn}</strong><span>{t('Recommendations')}</span></div>
      <div class="cnt pass"><strong>{counts.pass}</strong><span>{t('Passed')}</span></div>
    </div>
    <p class="faint small meta">{t('Checked {date} · {ms} ms · {platform}', { date: dateTime(r.timestamp_unix), ms: r.duration_ms, platform: r.platform })}</p>
  </section>

  <div class="row between toolbar">
    <div class="seg">
      <button class:on={filter === 'issues'} onclick={() => (filter = 'issues')}>{t('Needs attention ({n})', { n: counts.fail + counts.warn })}</button>
      <button class:on={filter === 'pass'} onclick={() => (filter = 'pass')}>{t('Passed ({n})', { n: counts.pass })}</button>
      <button class:on={filter === 'all'} onclick={() => (filter = 'all')}>{t('All')}</button>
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
              {#if f.status !== 'pass' && f.status !== 'info'}<span class="chip {f.severity}">{severityLabel(f.severity)}</span>{/if}
            </summary>
            <div class="body">
              <p class="muted selectable pre">{f.detail}</p>
              {#if f.remediation && f.status !== 'pass'}
                <p class="fix selectable"><strong>{t('Fix:')}</strong> {f.remediation}</p>
              {/if}
            </div>
          </details>
        </li>
      {:else}
        <li class="card none"><Icon name="check" /> {t('Nothing to do – all good.')}</li>
      {/each}
    </ul>
  {/key}
{/if}

{#if !platform.android}
<section class="card autostart">
  <div class="row between">
    <div>
      <h2>{t('Autostart entries')}</h2>
      <p class="faint small">
        {#if autostart}
          {t('{n} entries · {s} suspicious', { n: autostart.length, s: suspiciousCount })}
        {:else}
          {t('Programs that start automatically')}
        {/if}
      </p>
    </div>
    <button class="btn sm" onclick={loadAutostart} disabled={loadingAutostart}>
      {#if loadingAutostart}<span class="spinner"></span>{:else}<Icon name="refresh" size={15} />{/if}
      {autostart ? t('Check again') : t('Show autostart entries')}
    </button>
  </div>
  {#if autostart}
    <ul class="entries enter">
      {#each autostart as e, i (i)}
        <li class:sus={e.suspicious.length}>
          <div class="row between">
            <strong>{e.name}</strong>
            <span class="row tags">
              {#each e.suspicious as s (s)}<span class="chip danger">{t(s)}</span>{/each}
            </span>
          </div>
          <span class="mono faint selectable cmd" title={e.command}>{e.command}</span>
          <span class="faint small">{e.location}</span>
        </li>
      {/each}
    </ul>
  {/if}
</section>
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
  .pre { white-space: pre-line; word-break: break-word; }
  .fix { background: var(--bg-2); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px; color: var(--text-2); }
  .fix strong { color: var(--accent); }
  .none { display: flex; gap: 10px; align-items: center; color: var(--ok); }

  .autostart { margin-top: 22px; }

  @media (max-width: 640px) {
    .head { flex-wrap: wrap; gap: 12px; }
    .summary { flex-direction: column; align-items: stretch; gap: 16px; }
    .summary :global(.ring) { align-self: center; }
    .counts { flex-direction: column; gap: 6px; }
    .cnt { flex-direction: row; align-items: center; gap: 12px; padding: 8px 14px; }
    .cnt strong { font-size: 22px; min-width: 32px; }
    .meta { position: static; text-align: center; }
    summary { flex-wrap: wrap; padding: 12px 14px; gap: 8px 10px; }
    .ttl { flex: 1 1 calc(100% - 40px); }
    .body { padding: 0 14px 14px; }
    .toolbar .seg { width: 100%; }
  }
  .entries { list-style: none; margin: 14px 0 0; padding: 0; display: flex; flex-direction: column; gap: 6px; max-height: 460px; overflow-y: auto; }
  .entries li { display: flex; flex-direction: column; gap: 2px; padding: 10px 12px; border-radius: 10px; background: var(--bg-2); border: 1px solid var(--border); }
  .entries li.sus { border-color: rgba(255, 85, 119, 0.5); }
  .cmd { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .tags { gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
</style>
