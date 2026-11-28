<script lang="ts">
  import { open } from '@tauri-apps/plugin-dialog';
  import Icon from '../lib/Icon.svelte';
  import Radar from '../components/Radar.svelte';
  import { api, type Detection, type Profile, type ScanKind, type Settings } from '../lib/api';
  import { app, platform, refreshOverview, saveSettings, startScan, toast } from '../lib/store.svelte';
  import { bytes, duration, num, profileLabel } from '../lib/format';
  import { t } from '../lib/i18n.svelte';

  let kind = $state<ScanKind>('quick');
  let custom = $state<string[]>([]);

  const kinds = $derived(
    platform.android
      ? [
          { id: 'quick' as ScanKind, title: t('Installed apps'), text: t('Checks the APK of every app you installed against the malware databases and rules.'), icon: 'bolt' },
          { id: 'full' as ScanKind, title: t('All apps & downloads'), text: t('Also system apps and the Downloads folder.'), icon: 'scan' },
        ]
      : [
          { id: 'quick' as ScanKind, title: t('Quick scan'), text: t('Downloads, Desktop, Temp, running programs & autostart – the most common infection spots.'), icon: 'bolt' },
          { id: 'full' as ScanKind, title: t('Full scan'), text: t('All local drives. Repeated scans are very fast thanks to the hash cache.'), icon: 'scan' },
          { id: 'custom' as ScanKind, title: t('Custom'), text: t('Check specific folders or drives, e.g. a USB stick.'), icon: 'folder' },
        ],
  );
  const profiles = $derived([
    { id: 'eco' as Profile, icon: 'leaf', text: t('1 thread, lowest priority – unnoticeable in the background.') },
    { id: 'balanced' as Profile, icon: 'gauge', text: t('Half the cores, background priority – recommended.') },
    { id: 'turbo' as Profile, icon: 'bolt', text: t('All cores, normal priority – maximum speed.') },
  ]);
  type DeepKey = 'scan_archives' | 'scan_processes' | 'scan_autostart';
  const deep = $derived(
    [
      { key: 'scan_archives' as DeepKey, title: t('Inside archives'), text: t('ZIP, JAR, APK, Office documents') },
      { key: 'scan_processes' as DeepKey, title: t('Running programs'), text: t('Executables currently in memory') },
      { key: 'scan_autostart' as DeepKey, title: t('Autostart entries'), text: t('Run keys, services, scheduled tasks') },
    ].filter((d) => !platform.android || d.key === 'scan_archives'),
  );

  async function uninstall(d: Detection) {
    try {
      await api.uninstallApp(d.app!);
    } catch (e) {
      toast('error', String(e));
    }
  }

  const p = $derived(app.scan.progress);
  const running = $derived(app.scan.running);
  const fraction = $derived(p && p.walking_done && p.files_discovered > 0 ? (p.files_scanned + p.files_skipped) / p.files_discovered : 0);
  const rate = $derived(p && p.elapsed_ms > 500 ? (p.bytes_read / p.elapsed_ms) * 1000 : 0);
  const visible = $derived(app.scan.detections.filter((d) => !app.scan.handled[key(d)]));
  const threats = $derived(app.scan.detections.filter((d) => d.kind === 'signature' || d.kind === 'rule').length);
  const runningTitle = $derived(
    p?.paused
      ? t('Paused')
      : app.scan.scheduled
        ? t('Scheduled scan running …')
        : t('{kind} running …', { kind: kinds.find((k) => k.id === app.scan.kind)?.title ?? '' }),
  );

  function key(d: Detection) {
    return d.path + '|' + (d.archive_entry ?? '') + '|' + d.name;
  }

  async function pickFolders() {
    const sel = await open({ directory: true, multiple: true, title: t('Choose folders to scan') });
    if (!sel) return;
    const list = Array.isArray(sel) ? sel : [sel];
    custom = [...new Set([...custom, ...list])];
  }

  function setProfile(id: Profile) {
    if (app.settings) saveSettings({ ...app.settings, profile: id }, true);
  }

  function toggleDeep(k: DeepKey) {
    if (app.settings) saveSettings({ ...app.settings, [k]: !app.settings[k] } as Settings, true);
  }

  async function quarantine(list: Detection[]) {
    // an archive is quarantined as a whole – only once, even with several hits inside
    const unique = [...new Map(list.map((d) => [d.path, d])).values()];
    const res = await api.quarantine(unique.map((d) => ({ path: d.path, name: d.name })));
    for (const d of list) if (!res.failed.some((f) => f.startsWith(d.path))) app.scan.handled[key(d)] = 'quarantined';
    if (res.moved.length) toast('ok', t('{n} file(s) moved to quarantine.', { n: res.moved.length }));
    if (res.failed.length) toast('error', t('Failed: {e}', { e: res.failed[0] }), 8000);
    refreshOverview();
  }

  const kindLabel = $derived({ signature: t('Malware'), heuristic: t('Suspicious'), test: t('Test file'), rule: t('Rule match') });
  const kindTone = { signature: 'danger', heuristic: 'warn', test: 'info', rule: 'danger' };
</script>

<header class="row between head">
  <div>
    <h1>{t('Scan')}</h1>
    <p class="muted">{t('Check files against up-to-date malware databases')}</p>
  </div>
  {#if !running && app.scan.summary}
    <button class="btn" onclick={() => ((app.scan.summary = null), (app.scan.detections = []))}><Icon name="refresh" /> {t('New scan')}</button>
  {/if}
</header>

{#if running}
  <!-- ───────── Running scan ───────── -->
  <section class="card live">
    <Radar active={true} paused={p?.paused ?? false} blips={app.scan.detections.length}>
      <strong class="big">{num(p?.files_scanned ?? 0)}</strong>
      <span class="faint small">{t('files checked')}</span>
    </Radar>

    <div class="live-info">
      <div class="row between">
        <h2>{runningTitle}</h2>
        <span class="chip neutral">{profileLabel(app.scan.scheduled ? 'eco' : (app.settings?.profile ?? 'balanced'))}</span>
      </div>

      <div class="bar" class:indeterminate={!p?.walking_done}>
        <i style:transform={p?.walking_done ? `scaleX(${fraction})` : undefined}></i>
      </div>
      <p class="path mono faint" title={p?.current_path}>{p?.current_path || t('Looking for files …')}</p>

      <div class="stats">
        <div><span class="faint small">{t('Discovered')}</span><strong>{num(p?.files_discovered ?? 0)}</strong></div>
        <div><span class="faint small">{t('Read')}</span><strong>{bytes(p?.bytes_read ?? 0)}</strong></div>
        <div><span class="faint small">{t('Throughput')}</span><strong>{bytes(rate)}/s</strong></div>
        <div><span class="faint small">{t('YARA checked')}</span><strong>{num(p?.yara_files ?? 0)}</strong></div>
        <div><span class="faint small">{t('In archives')}</span><strong>{num(p?.archive_entries ?? 0)}</strong></div>
        <div class:alert={(p?.threats ?? 0) > 0}><span class="faint small">{t('Detections')}</span><strong>{p?.threats ?? 0}</strong></div>
      </div>

      <div class="row">
        {#if p?.paused}
          <button class="btn" onclick={() => api.controlScan('resume')}><Icon name="play" /> {t('Resume')}</button>
        {:else}
          <button class="btn" onclick={() => api.controlScan('pause')}><Icon name="pause" /> {t('Pause')}</button>
        {/if}
        <button class="btn danger" onclick={() => api.controlScan('cancel')}><Icon name="stop" /> {t('Cancel')}</button>
        <span class="spacer"></span>
        <span class="faint small">{duration(p?.elapsed_ms ?? 0)}</span>
      </div>
    </div>
  </section>
{:else if app.scan.summary}
  <!-- ───────── Result ───────── -->
  {@const s = app.scan.summary}
  <section class="card result {threats ? 'bad' : 'good'}">
    <div class="badge"><Icon name={threats ? 'alert' : 'check'} size={30} stroke={2.4} /></div>
    <div>
      <h2>
        {#if s.cancelled}{t('Scan cancelled')}{:else if threats}{t('{n} threat(s) found', { n: threats })}{:else}{t('No threats found')}{/if}
      </h2>
      <p class="muted">
        {t('{files} files in {dur} · {bytes} read · {cache} from cache · {arch} in archives · {skipped} skipped · {threads} thread(s)', {
          files: num(s.files_scanned),
          dur: duration(s.duration_ms),
          bytes: bytes(s.bytes_read),
          cache: num(s.files_from_cache),
          arch: num(s.archive_entries ?? 0),
          skipped: num(s.files_skipped),
          threads: s.threads,
        })}
      </p>
    </div>
  </section>
{:else}
  <!-- ───────── Setup ───────── -->
  <section class="kinds stagger">
    {#each kinds as k, i (k.id)}
      <button class="card kind" class:on={kind === k.id} style="--i:{i}" onclick={() => (kind = k.id)}>
        <span class="ico"><Icon name={k.icon} size={22} /></span>
        <h3>{k.title}</h3>
        <p class="muted small">{k.text}</p>
      </button>
    {/each}
  </section>

  {#if kind === 'custom'}
    <section class="card folders enter">
      <div class="row between">
        <h3>{t('Folders')}</h3>
        <button class="btn sm" onclick={pickFolders}><Icon name="plus" size={16} /> {t('Add folder')}</button>
      </div>
      {#each custom as c (c)}
        <div class="row folder"><Icon name="folder" size={16} /><span class="mono">{c}</span><span class="spacer"></span>
          <button class="btn ghost sm" aria-label={t('Remove')} onclick={() => (custom = custom.filter((x) => x !== c))}><Icon name="x" size={14} /></button>
        </div>
      {:else}
        <p class="faint small">{t('No folders selected yet.')}</p>
      {/each}
    </section>
  {/if}

  <section class="card deep">
    <h3>{t('Deep scan')}</h3>
    <div class="deep-grid">
      {#each deep as d (d.key)}
        <label class="deep-opt" class:on={app.settings?.[d.key]}>
          <span class="switch"><input type="checkbox" checked={app.settings?.[d.key] ?? false} onchange={() => toggleDeep(d.key)} /><span></span></span>
          <span><strong>{d.title}</strong><br /><span class="faint small">{d.text}</span></span>
        </label>
      {/each}
    </div>
  </section>

  <section class="card setup">
    <div>
      <h3>{t('Performance profile')}</h3>
      <p class="faint small">{profiles.find((x) => x.id === (app.settings?.profile ?? 'balanced'))?.text}</p>
    </div>
    <div class="seg" role="radiogroup" aria-label={t('Performance profile')}>
      {#each profiles as pr (pr.id)}
        <button class:on={app.settings?.profile === pr.id} role="radio" aria-checked={app.settings?.profile === pr.id} onclick={() => setProfile(pr.id)}>
          <Icon name={pr.icon} size={16} />{profileLabel(pr.id)}
        </button>
      {/each}
    </div>
    <span class="spacer"></span>
    <button class="btn primary lg" disabled={kind === 'custom' && custom.length === 0} onclick={() => startScan(kind, kind === 'custom' ? custom : undefined)}>
      <Icon name="play" /> {t('Start scan')}
    </button>
  </section>
{/if}

{#if app.scan.detections.length}
  <section class="card detections">
    <div class="row between">
      <h2>{t('Detections')} <span class="faint">({app.scan.detections.length})</span></h2>
      {#if visible.some((d) => d.kind !== 'heuristic' && !d.app) && !running}
        <button class="btn danger sm" onclick={() => quarantine(visible.filter((d) => d.kind !== 'heuristic' && !d.app))}>
          <Icon name="quarantine" size={15} /> {t('Quarantine all malware')}
        </button>
      {/if}
    </div>
    <ul class="list stagger">
      {#each app.scan.detections as d, i (key(d))}
        {@const h = app.scan.handled[key(d)]}
        <li class:handled={h} style="--i:{i}">
          <span class="chip {kindTone[d.kind]}">{kindLabel[d.kind]}</span>
          <div class="det">
            <strong>{d.name}</strong>
            <span class="mono faint selectable" title={d.path}>{d.path}{#if d.archive_entry}<span class="inner"> ▸ {d.archive_entry}</span>{/if}</span>
            {#if d.reason}<span class="small muted">{t(d.reason)}</span>{/if}
          </div>
          {#if h}
            <span class="chip {h === 'quarantined' ? 'ok' : 'neutral'}">{h === 'quarantined' ? t('Quarantined') : t('Ignored')}</span>
          {:else if !running && d.app}
            <button class="btn sm danger" onclick={() => uninstall(d)}>{t('Uninstall')}</button>
          {:else if !running}
            <button class="btn sm" onclick={() => quarantine([d])}>{t('Quarantine')}</button>
            <button class="btn ghost sm" onclick={() => (app.scan.handled[key(d)] = 'ignored')}>{t('Ignore')}</button>
          {/if}
        </li>
      {/each}
    </ul>
  </section>
{/if}

<style>
  .head { margin-bottom: 22px; }
  .kinds { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 16px; }
  .kind {
    display: flex; flex-direction: column; gap: 6px; text-align: left; cursor: pointer; color: inherit; font: inherit;
    transition: border-color 0.15s, transform 0.2s var(--ease), background-color 0.15s;
  }
  .kind:hover { transform: translateY(-2px); border-color: var(--border-strong); }
  .kind.on { border-color: rgba(52, 245, 200, 0.55); background: linear-gradient(180deg, rgba(52, 245, 200, 0.06), var(--surface) 60%); }
  .kind .ico { width: 42px; height: 42px; border-radius: 12px; display: grid; place-items: center; background: var(--surface-3); color: var(--text-2); margin-bottom: 8px; transition: background-color .15s, color .15s; }
  .kind.on .ico { background: var(--accent-soft); color: var(--accent); }

  .deep { margin-bottom: 16px; display: flex; flex-direction: column; gap: 12px; }
  .deep-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
  .deep-opt {
    display: flex; gap: 12px; align-items: flex-start; padding: 12px; border-radius: 11px; cursor: pointer;
    background: var(--bg-2); border: 1px solid var(--border); transition: border-color 0.15s;
  }
  .deep-opt.on { border-color: rgba(52, 245, 200, 0.4); }

  .setup { display: flex; align-items: center; gap: 24px; flex-wrap: wrap; }
  .folders { margin-bottom: 16px; display: flex; flex-direction: column; gap: 8px; }
  .folder { padding: 6px 10px; background: var(--bg-2); border-radius: 8px; color: var(--text-2); }

  .live { display: flex; gap: 40px; align-items: center; padding: 30px; }
  .live-info { flex: 1; display: flex; flex-direction: column; gap: 14px; min-width: 0; }
  .big { font-size: 34px; font-weight: 700; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
  .path { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; height: 20px; }
  .stats { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
  .stats > div { background: var(--bg-2); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; display: flex; flex-direction: column; }
  .stats strong { font-size: 17px; font-variant-numeric: tabular-nums; }
  .stats .alert { border-color: rgba(255, 85, 119, 0.5); }
  .stats .alert strong { color: var(--danger); }

  .result { display: flex; align-items: center; gap: 20px; }
  .badge { width: 60px; height: 60px; border-radius: 18px; display: grid; place-items: center; flex: none; animation: pop 0.45s var(--ease); }
  .good .badge { background: var(--ok-soft); color: var(--ok); }
  .bad .badge { background: var(--danger-soft); color: var(--danger); }

  .detections { margin-top: 16px; }
  .list { list-style: none; margin: 14px 0 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
  .list li { display: flex; align-items: center; gap: 12px; padding: 12px 14px; background: var(--bg-2); border: 1px solid var(--border); border-radius: 11px; transition: opacity 0.2s; }
  .list li.handled { opacity: 0.55; }
  .det { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .det .mono { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .det strong, .det span { overflow-wrap: anywhere; }
  .inner { color: var(--warn); }

  @media (max-width: 640px) {
    .live { padding: 18px; gap: 20px; }
    .live :global(.radar) { width: min(240px, 100%); }
    .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .setup { gap: 14px; }
    .setup .btn.lg { width: 100%; }
    .list li { flex-wrap: wrap; }
    .det { flex: 1 1 calc(100% - 100px); }
    .result { align-items: flex-start; }
    .head { flex-wrap: wrap; gap: 12px; }
  }

  @media (max-width: 1000px) {
    /* stacked: stretch the info column, otherwise it grows to the width of the longest file path */
    .live { flex-direction: column; align-items: stretch; }
    .live :global(.radar) { align-self: center; }
    .live-info { width: 100%; }
    .kinds, .deep-grid { grid-template-columns: 1fr; }
  }
</style>
