<script lang="ts">
  import { onMount } from 'svelte';
  import { open } from '@tauri-apps/plugin-dialog';
  import Icon from '../lib/Icon.svelte';
  import { api, type Paths } from '../lib/api';
  import { app, go, updateDb } from '../lib/store.svelte';
  import { ago, bytes, dateTime, num } from '../lib/format';

  let paths = $state<Paths | null>(null);
  onMount(async () => (paths = await api.paths()));

  const db = $derived(app.overview?.db);
  const total = $derived(db ? db.sha256_count + db.md5_count : 0);

  async function importFile() {
    const f = await open({
      multiple: false,
      title: 'Signaturdatei importieren',
      filters: [{ name: 'Signaturen', extensions: ['txt', 'sha256', 'md5', 'lst', 'hdb', 'hdu', 'hsb', 'hsu', 'cvd', 'cld', 'zip'] }],
    });
    if (typeof f === 'string') updateDb(f);
  }
</script>

<header class="row between head">
  <div>
    <h1>Datenbank</h1>
    <p class="muted">Aktuelle Malware-Signaturen aus öffentlichen Threat-Intelligence-Quellen</p>
  </div>
  <div class="row">
    <button class="btn" onclick={importFile} disabled={app.update.running}><Icon name="upload" /> Eigene Datei importieren</button>
    <button class="btn primary" onclick={() => updateDb()} disabled={app.update.running || app.scan.running}>
      {#if app.update.running}<span class="spinner"></span> Aktualisiere …{:else}<Icon name="download" /> Jetzt aktualisieren{/if}
    </button>
  </div>
</header>

{#if app.update.running}
  <section class="card progress enter">
    <div class="bar indeterminate"><i></i></div>
    <p class="muted small">{app.update.phase || 'Bitte warten …'}</p>
  </section>
{/if}

{#if app.update.error}
  <section class="card error enter">
    <Icon name="alert" />
    <div>
      <strong>Aktualisierung fehlgeschlagen</strong>
      <p class="muted small selectable">{app.update.error}</p>
    </div>
  </section>
{/if}

<section class="grid-4 stagger">
  <div class="card stat" style="--i:0"><span class="k">Signaturen gesamt</span><strong>{num(total)}</strong></div>
  <div class="card stat" style="--i:1"><span class="k">SHA-256 / MD5</span><strong>{num(db?.sha256_count ?? 0)} <span class="faint">/ {num(db?.md5_count ?? 0)}</span></strong></div>
  <div class="card stat" style="--i:2"><span class="k">Stand</span><strong>{total ? ago(db?.created_unix ?? 0) : '–'}</strong><span class="faint small">{total ? dateTime(db?.created_unix ?? 0) : ''}</span></div>
  <div class="card stat" style="--i:3"><span class="k">Größe auf der Platte</span><strong>{bytes(db?.file_size ?? 0)}</strong><span class="faint small">≈{bytes(Math.ceil(total * 1.5))} davon im RAM</span></div>
</section>

<h2 class="sec">Quellen</h2>
<section class="sources stagger">
  <div class="card src" style="--i:0">
    <div class="row between"><h3>MalwareBazaar <span class="faint">· abuse.ch</span></h3><span class="chip ok">Automatisch</span></div>
    <p class="muted small">Community-Datenbank mit über einer Million bestätigter Malware-Samples. Vollständiger Export wöchentlich, neue Samples der letzten 48 Stunden bei jeder Aktualisierung.</p>
    <p class="small">
      {#if app.settings?.abuse_ch_auth_key}
        <span class="chip ok"><Icon name="key" size={12} /> Auth-Key hinterlegt</span>
      {:else}
        <button class="link" onclick={() => go('settings')}>Kostenlosen Auth-Key hinterlegen</button>
        <span class="faint">– wird von abuse.ch für Downloads verlangt.</span>
      {/if}
    </p>
  </div>
  <div class="card src" style="--i:1">
    <div class="row between"><h3>ClamAV</h3><span class="chip {app.settings?.clamav_mirror ? 'ok' : 'neutral'}">{app.settings?.clamav_mirror ? 'Mirror aktiv' : 'Optional'}</span></div>
    <p class="muted small">Hash-Signaturen der Open-Source-Engine ClamAV. Über einen eigenen Mirror (z. B. <code>cvdupdate</code>) oder durch Import von <code>main.cvd</code>/<code>daily.cvd</code>.</p>
  </div>
  <div class="card src" style="--i:2">
    <div class="row between"><h3>Eigene Listen</h3><span class="chip neutral">Import</span></div>
    <p class="muted small">Eigene Hashlisten (SHA-256/MD5) oder ClamAV-Dateien (.hdb/.hsb/.cvd) importieren, z. B. aus Incident-Response-Berichten.</p>
    {#if paths}<p class="faint small mono selectable">{paths.feeds_dir}</p>{/if}
  </div>
</section>

{#if app.update.last?.sources.length}
  <h2 class="sec">Letzter Import</h2>
  <section class="card">
    <table>
      <thead><tr><th>Quelle</th><th>SHA-256</th><th>MD5</th></tr></thead>
      <tbody>
        {#each app.update.last.sources as s (s.source)}
          <tr><td class="mono">{s.source}</td><td>{num(s.sha256)}</td><td>{num(s.md5)}</td></tr>
        {/each}
      </tbody>
    </table>
  </section>
{/if}

<style>
  .head { margin-bottom: 22px; }
  .progress { margin-bottom: 16px; display: flex; flex-direction: column; gap: 10px; }
  .error { margin-bottom: 16px; display: flex; gap: 12px; color: var(--danger); border-color: rgba(255, 85, 119, 0.4); }
  .error strong { color: var(--text); }
  .stat { display: flex; flex-direction: column; gap: 4px; }
  .stat .k { color: var(--text-2); font-size: 12.5px; font-weight: 600; }
  .stat strong { font-size: 22px; }
  .sec { margin: 28px 0 12px; }
  .sources { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
  .src { display: flex; flex-direction: column; gap: 10px; }
  .link { background: none; border: 0; padding: 0; color: var(--accent); font: inherit; cursor: pointer; text-decoration: underline; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--text-3); font-weight: 600; font-size: 12px; }
  @media (max-width: 1100px) { .sources { grid-template-columns: 1fr; } }
</style>
