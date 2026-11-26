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
      title: 'Import signature file',
      filters: [{ name: 'Signatures', extensions: ['txt', 'sha256', 'md5', 'lst', 'hdb', 'hdu', 'hsb', 'hsu', 'cvd', 'cld', 'zip'] }],
    });
    if (typeof f === 'string') updateDb(f);
  }
</script>

<header class="row between head">
  <div>
    <h1>Database</h1>
    <p class="muted">Up-to-date malware signatures from public threat-intelligence sources</p>
  </div>
  <div class="row">
    <button class="btn" onclick={importFile} disabled={app.update.running}><Icon name="upload" /> Import custom file</button>
    <button class="btn primary" onclick={() => updateDb()} disabled={app.update.running || app.scan.running}>
      {#if app.update.running}<span class="spinner"></span> Updating …{:else}<Icon name="download" /> Update now{/if}
    </button>
  </div>
</header>

{#if app.update.running}
  <section class="card progress enter">
    <div class="bar indeterminate"><i></i></div>
    <p class="muted small">{app.update.phase || 'Please wait …'}</p>
  </section>
{/if}

{#if app.update.error}
  <section class="card error enter">
    <Icon name="alert" />
    <div>
      <strong>Update failed</strong>
      <p class="muted small selectable">{app.update.error}</p>
    </div>
  </section>
{/if}

<section class="grid-4 stagger">
  <div class="card stat" style="--i:0"><span class="k">Total signatures</span><strong>{num(total)}</strong></div>
  <div class="card stat" style="--i:1"><span class="k">SHA-256 / MD5</span><strong>{num(db?.sha256_count ?? 0)} <span class="faint">/ {num(db?.md5_count ?? 0)}</span></strong></div>
  <div class="card stat" style="--i:2"><span class="k">Last update</span><strong>{total ? ago(db?.created_unix ?? 0) : '–'}</strong><span class="faint small">{total ? dateTime(db?.created_unix ?? 0) : ''}</span></div>
  <div class="card stat" style="--i:3"><span class="k">Size on disk</span><strong>{bytes(db?.file_size ?? 0)}</strong><span class="faint small">≈{bytes(Math.ceil(total * 1.5))} of it in RAM</span></div>
</section>

<h2 class="sec">Sources</h2>
<section class="sources stagger">
  <div class="card src" style="--i:0">
    <div class="row between"><h3>MalwareBazaar <span class="faint">· abuse.ch</span></h3><span class="chip ok">Automatic</span></div>
    <p class="muted small">Community database with more than a million confirmed malware samples. Full export weekly, new samples from the last 48 hours on every update.</p>
    <p class="small">
      {#if app.settings?.abuse_ch_auth_key}
        <span class="chip ok"><Icon name="key" size={12} /> Auth-Key configured</span>
      {:else}
        <button class="link" onclick={() => go('settings')}>Add a free Auth-Key</button>
        <span class="faint">– required by abuse.ch for downloads.</span>
      {/if}
    </p>
  </div>
  <div class="card src" style="--i:1">
    <div class="row between"><h3>ClamAV</h3><span class="chip {app.settings?.clamav_mirror ? 'ok' : 'neutral'}">{app.settings?.clamav_mirror ? 'Mirror active' : 'Optional'}</span></div>
    <p class="muted small">Hash signatures of the open-source ClamAV engine. Via a private mirror (e.g. <code>cvdupdate</code>) or by importing <code>main.cvd</code>/<code>daily.cvd</code>.</p>
  </div>
  <div class="card src" style="--i:2">
    <div class="row between"><h3>Custom lists</h3><span class="chip neutral">Import</span></div>
    <p class="muted small">Import your own hash lists (SHA-256/MD5) or ClamAV files (.hdb/.hsb/.cvd), e.g. from incident-response reports.</p>
    {#if paths}<p class="faint small mono selectable">{paths.feeds_dir}</p>{/if}
  </div>
</section>

{#if app.update.last?.sources.length}
  <h2 class="sec">Last import</h2>
  <section class="card">
    <table>
      <thead><tr><th>Source</th><th>SHA-256</th><th>MD5</th></tr></thead>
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
