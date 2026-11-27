<script lang="ts">
  import Icon from '../lib/Icon.svelte';
  import ScoreRing from '../components/ScoreRing.svelte';
  import { app, go, platform, runAudit, startScan, updateDb } from '../lib/store.svelte';
  import { ago, bytes, num } from '../lib/format';
  import { t } from '../lib/i18n.svelte';

  const o = $derived(app.overview);
  const sigs = $derived(o ? o.db.sha256_count + o.db.md5_count : 0);
  const lastThreats = $derived(o?.last_scan?.detections.filter((d) => d.kind === 'signature' || d.kind === 'rule').length ?? 0);

  const status = $derived.by(() => {
    if (!o) return { tone: 'neutral', title: t('Loading …'), text: '' };
    if (lastThreats > 0)
      return {
        tone: 'danger',
        title: t('Threats found'),
        text: t('The last scan found {n} malicious file(s). Review the detections and move them to quarantine.', { n: lastThreats }),
      };
    if (sigs === 0)
      return {
        tone: 'warn',
        title: t('Signature database missing'),
        text: t('Without an up-to-date database LTS only detects test files and masquerading tricks. Download the latest malware signatures now.'),
      };
    if (o.audit_score == null)
      return { tone: 'neutral', title: t('Not checked yet'), text: t('Run a vulnerability check to find insecure settings and outdated software.') };
    if (o.audit_score < 60)
      return { tone: 'danger', title: t('Action required'), text: t('{n} vulnerabilities and improvements found.', { n: o.audit_issues ?? 0 }) };
    if (o.audit_score < 85)
      return { tone: 'warn', title: t('Good, but could be better'), text: t('{n} item(s) can make your system even more secure.', { n: o.audit_issues ?? 0 }) };
    return { tone: 'ok', title: t('Your system is well protected'), text: t('No acute problems found. Scan regularly and keep the database up to date.') };
  });
  const badge = $derived(
    status.tone === 'ok' ? t('Protected') : status.tone === 'warn' ? t('Notice') : status.tone === 'danger' ? t('Attention') : t('Status'),
  );
</script>

<header class="head">
  <div>
    <h1>{t('Overview')}</h1>
    <p class="muted">{o?.platform ?? ''}</p>
  </div>
</header>

<section class="card hero tone-{status.tone}">
  <ScoreRing score={o?.audit_score ?? null} label={t('Security score')} />
  <div class="hero-text">
    <span class="chip {status.tone === 'neutral' ? 'neutral' : status.tone}">{badge}</span>
    <h2 class="title">{status.title}</h2>
    <p class="muted">{status.text}</p>
    <div class="row actions">
      {#if sigs === 0}
        <button class="btn primary lg" onclick={() => updateDb()} disabled={app.update.running}>
          <Icon name="download" /> {t('Download database')}
        </button>
      {:else if lastThreats > 0}
        <button class="btn primary lg" onclick={() => go('scan')}><Icon name="alert" /> {t('View detections')}</button>
      {:else}
        <button class="btn primary lg" onclick={() => startScan('quick')} disabled={app.scan.running}>
          <Icon name="play" /> {t('Quick scan')}
        </button>
      {/if}
      <button class="btn lg" onclick={() => { go('audit'); runAudit(); }} disabled={app.audit.running}>
        <Icon name="audit" /> {t('Check vulnerabilities')}
      </button>
      <button class="btn ghost lg" onclick={() => startScan('full')} disabled={app.scan.running}>{t('Full scan')}</button>
    </div>
  </div>
</section>

<section class="grid-4 stagger">
  <button class="card stat" style="--i:0" onclick={() => go('scan')}>
    <span class="ico"><Icon name="scan" /></span>
    <span class="k">{t('Last scan')}</span>
    <strong>{o?.last_scan ? ago(o.last_scan.started_unix) : t('Never')}</strong>
    <span class="faint small">
      {#if o?.last_scan}
        {t('{files} files · {n} detection(s)', { files: num(o.last_scan.files_scanned), n: o.last_scan.detections.length })}
      {:else}
        {t('Run your first scan')}
      {/if}
    </span>
  </button>
  <button class="card stat" style="--i:1" onclick={() => go('database')}>
    <span class="ico"><Icon name="database" /></span>
    <span class="k">{t('Signatures')}</span>
    <strong>{num(sigs)}</strong>
    <span class="faint small">
      {sigs ? t('Updated {ago} · {size}', { ago: ago(o?.db.created_unix ?? 0), size: bytes(o?.db.file_size ?? 0) }) : t('Not loaded')}
    </span>
  </button>
  <button class="card stat" style="--i:2" onclick={() => go('audit')}>
    <span class="ico"><Icon name="audit" /></span>
    <span class="k">{t('Vulnerabilities')}</span>
    <strong>{o?.audit_issues ?? '–'}</strong>
    <span class="faint small">{o?.audit_score != null ? t('Security score {n}/100', { n: o.audit_score }) : t('Not checked yet')}</span>
  </button>
  <button class="card stat" style="--i:3" onclick={() => go('quarantine')}>
    <span class="ico"><Icon name="quarantine" /></span>
    <span class="k">{t('Quarantine')}</span>
    <strong>{o?.quarantine_count ?? 0}</strong>
    <span class="faint small">{t('safely isolated files')}</span>
  </button>
</section>

<section class="card tip enter">
  <Icon name="info" />
  <p class="muted small">
    {#if platform.android}
      <strong>{t('Keep Google Play Protect enabled.')}</strong>
      {t('LTS checks your apps against threat-intelligence feeds and rules and shows risky settings and permissions. Install apps only from app stores you trust.')}
    {:else}
      <strong>{t('LTS complements your antivirus instead of replacing it.')}</strong>
      {t("Keep Microsoft Defender (or another real-time protection) enabled. LTS is a lightweight second-opinion scanner with its own threat-intelligence feeds and shows you vulnerabilities that antivirus products don't report.")}
    {/if}
  </p>
</section>

<style>
  .head { margin-bottom: 22px; }
  .hero {
    display: flex; align-items: center; gap: 36px; padding: 30px 34px; margin-bottom: 18px;
    position: relative; overflow: hidden;
  }
  .hero::before {
    content: ''; position: absolute; right: -120px; top: -140px; width: 420px; height: 420px; border-radius: 50%;
    background: radial-gradient(circle, var(--glow, rgba(52, 245, 200, 0.10)), transparent 65%); pointer-events: none;
  }
  .tone-warn { --glow: rgba(251, 191, 36, 0.10); }
  .tone-danger { --glow: rgba(255, 85, 119, 0.13); }
  .tone-neutral { --glow: rgba(96, 165, 250, 0.08); }
  .hero-text { display: flex; flex-direction: column; gap: 10px; align-items: flex-start; min-width: 0; }
  .title { font-size: 24px; }
  .actions { margin-top: 10px; flex-wrap: wrap; }

  .stat {
    display: flex; flex-direction: column; gap: 4px; text-align: left; cursor: pointer; color: inherit; font: inherit;
    transition: border-color 0.15s, transform 0.2s var(--ease);
  }
  .stat:hover { border-color: var(--border-strong); transform: translateY(-2px); }
  .stat .ico {
    width: 36px; height: 36px; border-radius: 10px; display: grid; place-items: center; margin-bottom: 8px;
    background: var(--accent-soft); color: var(--accent);
  }
  .stat .k { color: var(--text-2); font-size: 12.5px; font-weight: 600; }
  .stat strong { font-size: 22px; letter-spacing: -0.01em; }

  .tip { display: flex; gap: 14px; align-items: flex-start; margin-top: 18px; color: var(--info); padding: 16px 20px; }
  .tip strong { color: var(--text); }

  @media (max-width: 860px) { .hero { flex-direction: column; align-items: flex-start; } }
  @media (max-width: 640px) {
    .hero { padding: 20px 18px; gap: 20px; align-items: stretch; }
    .hero :global(.ring) { align-self: center; }
    .title { font-size: 20px; }
    .actions .btn { flex: 1 1 100%; }
    .stat strong { font-size: 18px; }
  }
</style>
