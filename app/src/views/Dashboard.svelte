<script lang="ts">
  import Icon from '../lib/Icon.svelte';
  import ScoreRing from '../components/ScoreRing.svelte';
  import { app, go, runAudit, startScan, updateDb } from '../lib/store.svelte';
  import { ago, bytes, num } from '../lib/format';

  const o = $derived(app.overview);
  const sigs = $derived(o ? o.db.sha256_count + o.db.md5_count : 0);
  const lastThreats = $derived(o?.last_scan?.detections.filter((d) => d.kind === 'signature').length ?? 0);

  const status = $derived.by(() => {
    if (!o) return { tone: 'neutral', title: 'Lade …', text: '' };
    if (lastThreats > 0)
      return { tone: 'danger', title: 'Bedrohungen gefunden', text: `Der letzte Scan hat ${lastThreats} schädliche Datei(en) gefunden. Prüfe die Funde und verschiebe sie in die Quarantäne.` };
    if (sigs === 0)
      return { tone: 'warn', title: 'Signaturdatenbank fehlt', text: 'Ohne aktuelle Datenbank erkennt LTS nur Testdateien und Tarntricks. Lade jetzt die neuesten Malware-Signaturen.' };
    if (o.audit_score == null)
      return { tone: 'neutral', title: 'Noch nicht geprüft', text: 'Starte eine Schwachstellenprüfung, um unsichere Einstellungen und veraltete Software zu finden.' };
    if (o.audit_score < 60)
      return { tone: 'danger', title: 'Erheblicher Handlungsbedarf', text: `${o.audit_issues} Schwachstelle(n) und Verbesserungen gefunden.` };
    if (o.audit_score < 85)
      return { tone: 'warn', title: 'Gut, aber verbesserbar', text: `${o.audit_issues} Punkt(e) können dein System noch sicherer machen.` };
    return { tone: 'ok', title: 'Dein System ist gut geschützt', text: 'Keine akuten Probleme gefunden. Scanne regelmäßig und halte die Datenbank aktuell.' };
  });
</script>

<header class="head">
  <div>
    <h1>Übersicht</h1>
    <p class="muted">{o?.platform ?? ''}</p>
  </div>
</header>

<section class="card hero tone-{status.tone}">
  <ScoreRing score={o?.audit_score ?? null} />
  <div class="hero-text">
    <span class="chip {status.tone === 'neutral' ? 'neutral' : status.tone}">
      {status.tone === 'ok' ? 'Geschützt' : status.tone === 'warn' ? 'Hinweis' : status.tone === 'danger' ? 'Achtung' : 'Status'}
    </span>
    <h2 class="title">{status.title}</h2>
    <p class="muted">{status.text}</p>
    <div class="row actions">
      {#if sigs === 0}
        <button class="btn primary lg" onclick={() => updateDb()} disabled={app.update.running}>
          <Icon name="download" /> Datenbank laden
        </button>
      {:else if lastThreats > 0}
        <button class="btn primary lg" onclick={() => go('scan')}><Icon name="alert" /> Funde ansehen</button>
      {:else}
        <button class="btn primary lg" onclick={() => startScan('quick')} disabled={app.scan.running}>
          <Icon name="play" /> Schnellscan
        </button>
      {/if}
      <button class="btn lg" onclick={() => { go('audit'); runAudit(); }} disabled={app.audit.running}>
        <Icon name="audit" /> Schwachstellen prüfen
      </button>
      <button class="btn ghost lg" onclick={() => startScan('full')} disabled={app.scan.running}>Vollständiger Scan</button>
    </div>
  </div>
</section>

<section class="grid-4 stagger">
  <button class="card stat" style="--i:0" onclick={() => go('scan')}>
    <span class="ico"><Icon name="scan" /></span>
    <span class="k">Letzter Scan</span>
    <strong>{o?.last_scan ? ago(o.last_scan.started_unix) : 'Noch nie'}</strong>
    <span class="faint small">
      {#if o?.last_scan}
        {num(o.last_scan.files_scanned)} Dateien · {o.last_scan.detections.length} Fund(e)
      {:else}
        Starte deinen ersten Scan
      {/if}
    </span>
  </button>
  <button class="card stat" style="--i:1" onclick={() => go('database')}>
    <span class="ico"><Icon name="database" /></span>
    <span class="k">Signaturen</span>
    <strong>{num(sigs)}</strong>
    <span class="faint small">{sigs ? `Stand ${ago(o?.db.created_unix ?? 0)} · ${bytes(o?.db.file_size ?? 0)}` : 'Nicht geladen'}</span>
  </button>
  <button class="card stat" style="--i:2" onclick={() => go('audit')}>
    <span class="ico"><Icon name="audit" /></span>
    <span class="k">Schwachstellen</span>
    <strong>{o?.audit_issues ?? '–'}</strong>
    <span class="faint small">{o?.audit_score != null ? `Sicherheitswert ${o.audit_score}/100` : 'Noch nicht geprüft'}</span>
  </button>
  <button class="card stat" style="--i:3" onclick={() => go('quarantine')}>
    <span class="ico"><Icon name="quarantine" /></span>
    <span class="k">Quarantäne</span>
    <strong>{o?.quarantine_count ?? 0}</strong>
    <span class="faint small">sicher isolierte Dateien</span>
  </button>
</section>

<section class="card tip enter">
  <Icon name="info" />
  <p class="muted small">
    <strong>LTS ergänzt deinen Virenschutz, statt ihn zu ersetzen.</strong> Lass Microsoft Defender (oder einen anderen
    Echtzeitschutz) aktiv. LTS ist ein sparsamer Zweitscanner mit eigenen Threat-Intelligence-Feeds und zeigt dir
    Schwachstellen, die Virenscanner nicht melden.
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
