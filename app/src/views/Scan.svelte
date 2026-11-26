<script lang="ts">
  import { open } from '@tauri-apps/plugin-dialog';
  import Icon from '../lib/Icon.svelte';
  import Radar from '../components/Radar.svelte';
  import { api, type Detection, type Profile, type ScanKind } from '../lib/api';
  import { app, refreshOverview, saveSettings, startScan, toast } from '../lib/store.svelte';
  import { bytes, duration, num, profileLabel } from '../lib/format';

  let kind = $state<ScanKind>('quick');
  let custom = $state<string[]>([]);

  const kinds: { id: ScanKind; title: string; text: string; icon: string }[] = [
    { id: 'quick', title: 'Schnellscan', text: 'Downloads, Desktop, Temp & Autostart – die häufigsten Infektionsorte.', icon: 'bolt' },
    { id: 'full', title: 'Vollständig', text: 'Alle lokalen Laufwerke. Wiederholte Scans sind dank Hash-Cache sehr schnell.', icon: 'scan' },
    { id: 'custom', title: 'Benutzerdefiniert', text: 'Bestimmte Ordner oder Laufwerke prüfen, z. B. einen USB-Stick.', icon: 'folder' },
  ];
  const profiles: { id: Profile; icon: string; text: string }[] = [
    { id: 'eco', icon: 'leaf', text: '1 Thread, niedrigste Priorität – unbemerkbar nebenbei.' },
    { id: 'balanced', icon: 'gauge', text: 'Halbe Kernzahl, Hintergrundpriorität – empfohlen.' },
    { id: 'turbo', icon: 'bolt', text: 'Alle Kerne, normale Priorität – maximale Geschwindigkeit.' },
  ];

  const p = $derived(app.scan.progress);
  const running = $derived(app.scan.running);
  const fraction = $derived(p && p.walking_done && p.files_discovered > 0 ? (p.files_scanned + p.files_skipped) / p.files_discovered : 0);
  const rate = $derived(p && p.elapsed_ms > 500 ? (p.bytes_read / p.elapsed_ms) * 1000 : 0);
  const visible = $derived(app.scan.detections.filter((d) => !app.scan.handled[key(d)]));
  const threats = $derived(app.scan.detections.filter((d) => d.kind === 'signature').length);

  function key(d: Detection) {
    return d.path + '|' + d.name;
  }

  async function pickFolders() {
    const sel = await open({ directory: true, multiple: true, title: 'Ordner zum Scannen wählen' });
    if (!sel) return;
    const list = Array.isArray(sel) ? sel : [sel];
    custom = [...new Set([...custom, ...list])];
  }

  function setProfile(id: Profile) {
    if (app.settings) saveSettings({ ...app.settings, profile: id });
  }

  async function quarantine(list: Detection[]) {
    const res = await api.quarantine(list.map((d) => ({ path: d.path, name: d.name })));
    for (const d of list) if (!res.failed.some((f) => f.startsWith(d.path))) app.scan.handled[key(d)] = 'quarantined';
    if (res.moved.length) toast('ok', `${res.moved.length} Datei(en) in Quarantäne verschoben.`);
    if (res.failed.length) toast('error', `Fehlgeschlagen: ${res.failed[0]}`, 8000);
    refreshOverview();
  }

  const kindLabel = { signature: 'Malware', heuristic: 'Verdächtig', test: 'Testdatei' };
  const kindTone = { signature: 'danger', heuristic: 'warn', test: 'info' };
</script>

<header class="row between head">
  <div>
    <h1>Scannen</h1>
    <p class="muted">Dateien mit aktuellen Malware-Datenbanken abgleichen</p>
  </div>
  {#if !running && app.scan.summary}
    <button class="btn" onclick={() => (app.scan.summary = null, app.scan.detections = [])}><Icon name="refresh" /> Neuer Scan</button>
  {/if}
</header>

{#if running}
  <!-- ───────── Laufender Scan ───────── -->
  <section class="card live">
    <Radar active={true} paused={p?.paused ?? false} blips={app.scan.detections.length}>
      <strong class="big">{num(p?.files_scanned ?? 0)}</strong>
      <span class="faint small">Dateien geprüft</span>
    </Radar>

    <div class="live-info">
      <div class="row between">
        <h2>{p?.paused ? 'Pausiert' : kinds.find((k) => k.id === app.scan.kind)?.title + ' läuft …'}</h2>
        <span class="chip neutral">{profileLabel[app.settings?.profile ?? 'balanced']}</span>
      </div>

      <div class="bar" class:indeterminate={!p?.walking_done}>
        <i style:transform={p?.walking_done ? `scaleX(${fraction})` : undefined}></i>
      </div>
      <p class="path mono faint" title={p?.current_path}>{p?.current_path || 'Suche Dateien …'}</p>

      <div class="stats">
        <div><span class="faint small">Gefunden</span><strong>{num(p?.files_discovered ?? 0)}</strong></div>
        <div><span class="faint small">Gelesen</span><strong>{bytes(p?.bytes_read ?? 0)}</strong></div>
        <div><span class="faint small">Durchsatz</span><strong>{bytes(rate)}/s</strong></div>
        <div><span class="faint small">Aus Cache</span><strong>{num(p?.files_from_cache ?? 0)}</strong></div>
        <div><span class="faint small">Dauer</span><strong>{duration(p?.elapsed_ms ?? 0)}</strong></div>
        <div class:alert={(p?.threats ?? 0) > 0}><span class="faint small">Funde</span><strong>{p?.threats ?? 0}</strong></div>
      </div>

      <div class="row">
        {#if p?.paused}
          <button class="btn" onclick={() => api.controlScan('resume')}><Icon name="play" /> Fortsetzen</button>
        {:else}
          <button class="btn" onclick={() => api.controlScan('pause')}><Icon name="pause" /> Pausieren</button>
        {/if}
        <button class="btn danger" onclick={() => api.controlScan('cancel')}><Icon name="stop" /> Abbrechen</button>
      </div>
    </div>
  </section>
{:else if app.scan.summary}
  <!-- ───────── Ergebnis ───────── -->
  {@const s = app.scan.summary}
  <section class="card result {threats ? 'bad' : 'good'}">
    <div class="badge"><Icon name={threats ? 'alert' : 'check'} size={30} stroke={2.4} /></div>
    <div>
      <h2>
        {#if s.cancelled}Scan abgebrochen{:else if threats}{threats} Bedrohung(en) gefunden{:else}Keine Bedrohungen gefunden{/if}
      </h2>
      <p class="muted">
        {num(s.files_scanned)} Dateien in {duration(s.duration_ms)} · {bytes(s.bytes_read)} gelesen ·
        {num(s.files_from_cache)} aus Cache · {num(s.files_skipped)} übersprungen · {s.threads} Thread(s)
      </p>
    </div>
  </section>
{:else}
  <!-- ───────── Einrichtung ───────── -->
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
        <h3>Ordner</h3>
        <button class="btn sm" onclick={pickFolders}><Icon name="plus" size={16} /> Ordner hinzufügen</button>
      </div>
      {#each custom as c (c)}
        <div class="row folder"><Icon name="folder" size={16} /><span class="mono">{c}</span><span class="spacer"></span>
          <button class="btn ghost sm" aria-label="Entfernen" onclick={() => (custom = custom.filter((x) => x !== c))}><Icon name="x" size={14} /></button>
        </div>
      {:else}
        <p class="faint small">Noch keine Ordner gewählt.</p>
      {/each}
    </section>
  {/if}

  <section class="card setup">
    <div>
      <h3>Leistungsprofil</h3>
      <p class="faint small">{profiles.find((x) => x.id === (app.settings?.profile ?? 'balanced'))?.text}</p>
    </div>
    <div class="seg" role="radiogroup" aria-label="Leistungsprofil">
      {#each profiles as pr (pr.id)}
        <button class:on={app.settings?.profile === pr.id} role="radio" aria-checked={app.settings?.profile === pr.id} onclick={() => setProfile(pr.id)}>
          <Icon name={pr.icon} size={16} />{profileLabel[pr.id]}
        </button>
      {/each}
    </div>
    <span class="spacer"></span>
    <button class="btn primary lg" disabled={kind === 'custom' && custom.length === 0} onclick={() => startScan(kind, kind === 'custom' ? custom : undefined)}>
      <Icon name="play" /> Scan starten
    </button>
  </section>
{/if}

{#if app.scan.detections.length}
  <section class="card detections">
    <div class="row between">
      <h2>Funde <span class="faint">({app.scan.detections.length})</span></h2>
      {#if visible.some((d) => d.kind !== 'heuristic') && !running}
        <button class="btn danger sm" onclick={() => quarantine(visible.filter((d) => d.kind !== 'heuristic'))}>
          <Icon name="quarantine" size={15} /> Alle Malware in Quarantäne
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
            <span class="mono faint selectable" title={d.path}>{d.path}</span>
            {#if d.reason}<span class="small muted">{d.reason}</span>{/if}
          </div>
          {#if h}
            <span class="chip {h === 'quarantined' ? 'ok' : 'neutral'}">{h === 'quarantined' ? 'In Quarantäne' : 'Ignoriert'}</span>
          {:else if !running}
            <button class="btn sm" onclick={() => quarantine([d])}>Quarantäne</button>
            <button class="btn ghost sm" onclick={() => (app.scan.handled[key(d)] = 'ignored')}>Ignorieren</button>
          {/if}
        </li>
      {/each}
    </ul>
  </section>
{/if}

<style>
  .head { margin-bottom: 22px; }
  .kinds { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; margin-bottom: 16px; }
  .kind {
    display: flex; flex-direction: column; gap: 6px; text-align: left; cursor: pointer; color: inherit; font: inherit;
    transition: border-color 0.15s, transform 0.2s var(--ease), background-color 0.15s;
  }
  .kind:hover { transform: translateY(-2px); border-color: var(--border-strong); }
  .kind.on { border-color: rgba(52, 245, 200, 0.55); background: linear-gradient(180deg, rgba(52, 245, 200, 0.06), var(--surface) 60%); }
  .kind .ico { width: 42px; height: 42px; border-radius: 12px; display: grid; place-items: center; background: var(--surface-3); color: var(--text-2); margin-bottom: 8px; transition: background-color .15s, color .15s; }
  .kind.on .ico { background: var(--accent-soft); color: var(--accent); }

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

  @media (max-width: 1000px) {
    .live { flex-direction: column; }
    .kinds { grid-template-columns: 1fr; }
  }
</style>
