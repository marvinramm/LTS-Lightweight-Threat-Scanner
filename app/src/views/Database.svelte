<script lang="ts">
  import { onMount } from 'svelte';
  import { open } from '@tauri-apps/plugin-dialog';
  import Icon from '../lib/Icon.svelte';
  import { api, type Paths } from '../lib/api';
  import { app, go, platform, updateDb } from '../lib/store.svelte';
  import { ago, bytes, dateTime, num } from '../lib/format';
  import { t } from '../lib/i18n.svelte';

  let paths = $state<Paths | null>(null);
  onMount(async () => (paths = await api.paths()));

  const db = $derived(app.overview?.db);
  const total = $derived(db ? db.sha256_count + db.md5_count : 0);
  // the missing key already has its own hint above
  const notes = $derived((app.update.last?.errors ?? []).filter((e) => !(app.settings && !app.settings.abuse_ch_auth_key && /auth[- ]?key/i.test(e))));

  async function importFile() {
    const f = await open({
      multiple: false,
      title: t('Import signature file'),
      filters: [{ name: t('Signatures'), extensions: ['txt', 'csv', 'sha256', 'md5', 'lst', 'hdb', 'hdu', 'hsb', 'hsu', 'cvd', 'cld', 'zip'] }],
    });
    if (typeof f === 'string') updateDb(f);
  }
</script>

<header class="row between head">
  <div>
    <h1>{t('Database')}</h1>
    <p class="muted">{t('Up-to-date malware signatures from public threat-intelligence sources')}</p>
  </div>
  <div class="row">
    {#if !platform.android}
      <button class="btn" onclick={importFile} disabled={app.update.running}><Icon name="upload" /> {t('Import custom file')}</button>
    {/if}
    <button class="btn primary" onclick={() => updateDb()} disabled={app.update.running || app.scan.running}>
      {#if app.update.running}<span class="spinner"></span> {t('Updating …')}{:else}<Icon name="download" /> {t('Update now')}{/if}
    </button>
  </div>
</header>

{#if app.settings && !app.settings.abuse_ch_auth_key}
  <details class="keywarn enter">
    <summary>
      <Icon name="key" size={16} />
      <span>{t('Free abuse.ch key missing – only part of the database')}</span>
      <button class="btn sm" onclick={(e) => { e.preventDefault(); go('settings'); }}>{t('Add key')}</button>
    </summary>
    <p class="muted small">{t('Since October 2026 abuse.ch only allows downloads with a personal key. Sign in at auth.abuse.ch (e.g. with GitHub), copy the key and paste it in the settings.')}</p>
  </details>
{/if}

{#if app.update.running}
  <section class="card progress enter">
    <div class="bar indeterminate"><i></i></div>
    <p class="muted small">{app.update.phase || t('Please wait …')}</p>
  </section>
{/if}

{#if notes.length && !app.update.running}
  <section class="card notes enter">
    <Icon name="info" size={18} />
    <div>
      <strong>{t('Notes from the last update')}</strong>
      <ul class="faint small selectable">
        {#each notes as e, i (i)}<li>{e}</li>{/each}
      </ul>
    </div>
  </section>
{/if}

{#if app.update.error}
  <section class="card error enter">
    <Icon name="alert" />
    <div>
      <strong>{t('Update failed')}</strong>
      <p class="muted small selectable">{app.update.error}</p>
    </div>
  </section>
{/if}

<section class="grid-4 stagger">
  <div class="card stat" style="--i:0"><span class="k">{t('Total signatures')}</span><strong>{num(total)}</strong></div>
  <div class="card stat" style="--i:1"><span class="k">{t('YARA rules')}</span><strong>{num(app.overview?.yara.rules ?? 0)}</strong><span class="faint small">{app.settings?.yara === false ? t('Off') : t('patterns, not just hashes')}</span></div>
  <div class="card stat" style="--i:2"><span class="k">{t('Last update')}</span><strong>{total ? ago(db?.created_unix ?? 0) : '–'}</strong><span class="faint small">{total ? dateTime(db?.created_unix ?? 0) : ''}</span></div>
  <div class="card stat" style="--i:3"><span class="k">{t('Size on disk')}</span><strong>{bytes(db?.file_size ?? 0)}</strong><span class="faint small">{t('≈{size} of it in RAM', { size: bytes(Math.ceil(total * 1.5)) })}</span></div>
</section>

<h2 class="sec">{t('Sources')}</h2>
<section class="sources stagger">
  <div class="card src" style="--i:0">
    <div class="row between"><h3>MalwareBazaar <span class="faint">· abuse.ch</span></h3><span class="chip ok">{t('Automatic')}</span></div>
    <p class="muted small">{t('Community database with more than a million confirmed malware samples. Full dump weekly, new samples from the last 48 hours on every update. Detections show the malware family.')}</p>
    <p class="small">
      {#if app.settings?.abuse_ch_auth_key}
        <span class="chip ok"><Icon name="key" size={12} /> {t('Auth-Key configured')}</span>
      {:else}
        <button class="link" onclick={() => go('settings')}>{t('Add a free Auth-Key')}</button>
        <span class="faint">{t('– required by abuse.ch for downloads.')}</span>
      {/if}
    </p>
  </div>
  <div class="card src" style="--i:1">
    <div class="row between"><h3>ClamAV</h3><span class="chip {app.settings?.clamav_mirror ? 'ok' : 'neutral'}">{app.settings?.clamav_mirror ? t('Mirror active') : t('Optional')}</span></div>
    <p class="muted small">{t('Hash signatures of the open-source ClamAV engine. Via a private mirror (e.g. cvdupdate) or by importing main.cvd/daily.cvd.')}</p>
  </div>
  <div class="card src" style="--i:2">
    <div class="row between"><h3>YARA Forge</h3><span class="chip {app.settings?.yara === false ? 'neutral' : 'ok'}">{app.settings?.yara === false ? t('Off') : t('Automatic')}</span></div>
    <p class="muted small">{t('Curated YARA rules from many security researchers. They recognise malware families by their patterns – including modified variants that no hash list knows yet.')}</p>
  </div>
  <div class="card src" style="--i:3">
    <div class="row between"><h3>CISA KEV</h3><span class="chip ok">{t('Automatic')}</span></div>
    <p class="muted small">{t('List of vulnerabilities that are being actively exploited. Installed programs are checked against it in the vulnerability check.')}</p>
  </div>
  <div class="card src" style="--i:4">
    <div class="row between"><h3>{t('Custom lists')}</h3><span class="chip neutral">{t('Import')}</span></div>
    <p class="muted small">{t('Import your own hash lists (SHA-256/MD5), MalwareBazaar CSV dumps or ClamAV files (.hdb/.hsb/.cvd). Own YARA rules (.yar) go into the yara folder.')}</p>
    {#if paths}<p class="faint small mono selectable">{paths.feeds_dir}<br />{paths.data_dir}{paths.data_dir.includes('\\') ? '\\' : '/'}yara</p>{/if}
  </div>
</section>

{#if app.update.last?.sources.length}
  <h2 class="sec">{t('Last import')}</h2>
  <section class="card">
    <table>
      <thead><tr><th>{t('Source')}</th><th>SHA-256</th><th>MD5</th></tr></thead>
      <tbody>
        {#each app.update.last.sources as s (s.source)}
          <tr><td class="mono">{s.source}</td><td>{num(s.sha256)}</td><td>{num(s.md5)}</td></tr>
        {/each}
      </tbody>
    </table>
  </section>
{/if}

<style>
  .notes { display: flex; gap: 12px; align-items: flex-start; margin-bottom: 16px; color: var(--info); }
  .notes strong { color: var(--text); }
  .notes ul { margin: 6px 0 0; padding-left: 18px; display: flex; flex-direction: column; gap: 4px; overflow-wrap: anywhere; }
  .head { margin-bottom: 22px; }
  .progress { margin-bottom: 16px; display: flex; flex-direction: column; gap: 10px; }
  .keywarn { margin-bottom: 14px; border-radius: 12px; background: var(--warn-soft); border: 1px solid rgba(251, 191, 36, 0.35); }
  .keywarn summary { display: flex; gap: 10px; align-items: center; padding: 7px 8px 7px 12px; cursor: pointer; list-style: none; color: var(--warn); font-weight: 600; font-size: 13px; }
  .keywarn summary::-webkit-details-marker { display: none; }
  .keywarn summary span { flex: 1; color: var(--text); min-width: 0; }
  .keywarn p { padding: 0 12px 10px 38px; margin: 0; }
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
  @media (max-width: 640px) {
    .head { flex-wrap: wrap; gap: 12px; }
    .stat strong { font-size: 18px; }
    table { font-size: 12px; }
  }
</style>
