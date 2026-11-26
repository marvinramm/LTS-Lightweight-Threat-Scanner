<script lang="ts">
  import Icon from '../lib/Icon.svelte';
  import ScoreRing from '../components/ScoreRing.svelte';
  import { app, go, runAudit, startScan, updateDb } from '../lib/store.svelte';
  import { ago, bytes, num } from '../lib/format';

  const o = $derived(app.overview);
  const sigs = $derived(o ? o.db.sha256_count + o.db.md5_count : 0);
  const lastThreats = $derived(o?.last_scan?.detections.filter((d) => d.kind === 'signature').length ?? 0);

  const status = $derived.by(() => {
    if (!o) return { tone: 'neutral', title: 'Loading …', text: '' };
    if (lastThreats > 0)
      return { tone: 'danger', title: 'Threats found', text: `The last scan found ${lastThreats} malicious file(s). Review the detections and move them to quarantine.` };
    if (sigs === 0)
      return { tone: 'warn', title: 'Signature database missing', text: 'Without an up-to-date database LTS only detects test files and masquerading tricks. Download the latest malware signatures now.' };
    if (o.audit_score == null)
      return { tone: 'neutral', title: 'Not checked yet', text: 'Run a vulnerability check to find insecure settings and outdated software.' };
    if (o.audit_score < 60)
      return { tone: 'danger', title: 'Action required', text: `${o.audit_issues} vulnerabilities and improvements found.` };
    if (o.audit_score < 85)
      return { tone: 'warn', title: 'Good, but could be better', text: `${o.audit_issues} item(s) can make your system even more secure.` };
    return { tone: 'ok', title: 'Your system is well protected', text: 'No acute problems found. Scan regularly and keep the database up to date.' };
  });
</script>

<header class="head">
  <div>
    <h1>Overview</h1>
    <p class="muted">{o?.platform ?? ''}</p>
  </div>
</header>

<section class="card hero tone-{status.tone}">
  <ScoreRing score={o?.audit_score ?? null} />
  <div class="hero-text">
    <span class="chip {status.tone === 'neutral' ? 'neutral' : status.tone}">
      {status.tone === 'ok' ? 'Protected' : status.tone === 'warn' ? 'Notice' : status.tone === 'danger' ? 'Attention' : 'Status'}
    </span>
    <h2 class="title">{status.title}</h2>
    <p class="muted">{status.text}</p>
    <div class="row actions">
      {#if sigs === 0}
        <button class="btn primary lg" onclick={() => updateDb()} disabled={app.update.running}>
          <Icon name="download" /> Download database
        </button>
      {:else if lastThreats > 0}
        <button class="btn primary lg" onclick={() => go('scan')}><Icon name="alert" /> View detections</button>
      {:else}
        <button class="btn primary lg" onclick={() => startScan('quick')} disabled={app.scan.running}>
          <Icon name="play" /> Quick scan
        </button>
      {/if}
      <button class="btn lg" onclick={() => { go('audit'); runAudit(); }} disabled={app.audit.running}>
        <Icon name="audit" /> Check vulnerabilities
      </button>
      <button class="btn ghost lg" onclick={() => startScan('full')} disabled={app.scan.running}>Full scan</button>
    </div>
  </div>
</section>

<section class="grid-4 stagger">
  <button class="card stat" style="--i:0" onclick={() => go('scan')}>
    <span class="ico"><Icon name="scan" /></span>
    <span class="k">Last scan</span>
    <strong>{o?.last_scan ? ago(o.last_scan.started_unix) : 'Never'}</strong>
    <span class="faint small">
      {#if o?.last_scan}
        {num(o.last_scan.files_scanned)} files · {o.last_scan.detections.length} detection(s)
      {:else}
        Run your first scan
      {/if}
    </span>
  </button>
  <button class="card stat" style="--i:1" onclick={() => go('database')}>
    <span class="ico"><Icon name="database" /></span>
    <span class="k">Signatures</span>
    <strong>{num(sigs)}</strong>
    <span class="faint small">{sigs ? `Updated ${ago(o?.db.created_unix ?? 0)} · ${bytes(o?.db.file_size ?? 0)}` : 'Not loaded'}</span>
  </button>
  <button class="card stat" style="--i:2" onclick={() => go('audit')}>
    <span class="ico"><Icon name="audit" /></span>
    <span class="k">Vulnerabilities</span>
    <strong>{o?.audit_issues ?? '–'}</strong>
    <span class="faint small">{o?.audit_score != null ? `Security score ${o.audit_score}/100` : 'Not checked yet'}</span>
  </button>
  <button class="card stat" style="--i:3" onclick={() => go('quarantine')}>
    <span class="ico"><Icon name="quarantine" /></span>
    <span class="k">Quarantine</span>
    <strong>{o?.quarantine_count ?? 0}</strong>
    <span class="faint small">safely isolated files</span>
  </button>
</section>

<section class="card tip enter">
  <Icon name="info" />
  <p class="muted small">
    <strong>LTS complements your antivirus instead of replacing it.</strong> Keep Microsoft Defender (or another
    real-time protection) enabled. LTS is a lightweight second-opinion scanner with its own threat-intelligence feeds
    and shows you vulnerabilities that antivirus products don't report.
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
</style>
