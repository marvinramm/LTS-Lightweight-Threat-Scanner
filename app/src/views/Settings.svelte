<script lang="ts">
  import { open } from '@tauri-apps/plugin-dialog';
  import Icon from '../lib/Icon.svelte';
  import { app, checkAppUpdate, installAppUpdate, platform, saveSettings } from '../lib/store.svelte';
  import { profileLabel } from '../lib/format';
  import { t } from '../lib/i18n.svelte';
  import notices from '../assets/third-party-notices.txt?raw';
  import type { LangPref, Profile, Settings } from '../lib/api';

  // local working copy, saved explicitly
  let s = $state<Settings | null>(app.settings ? structuredClone($state.snapshot(app.settings)) : null);
  $effect(() => {
    if (!s && app.settings) s = structuredClone($state.snapshot(app.settings));
  });
  const managed = $derived(app.overview?.self_update === false); // NixOS: the system installs updates
  const dirty = $derived(JSON.stringify(s) !== JSON.stringify(app.settings));

  async function addExclude() {
    const sel = await open({ directory: true, multiple: true, title: t('Exclude folders from scanning') });
    if (!sel || !s) return;
    const list = Array.isArray(sel) ? sel : [sel];
    s.excludes = [...new Set([...s.excludes, ...list])];
  }

  const hours = Array.from({ length: 24 }, (_, h) => h);
  const langs: { id: LangPref; label: string }[] = [
    { id: 'auto', label: 'System default' },
    { id: 'en', label: 'English' },
    { id: 'de', label: 'Deutsch' },
  ];
</script>

<header class="row between head">
  <div>
    <h1>{t('Settings')}</h1>
    <p class="muted">{t('Performance, data sources, background operation and appearance')}</p>
  </div>
  <button class="btn primary" disabled={!dirty || !s} onclick={() => s && saveSettings($state.snapshot(s) as Settings)}>
    <Icon name="check" /> {t('Save')}
  </button>
</header>

{#if s}
  <div class="stack">
    <section class="card group">
      <h2>{t('Scanning')}</h2>
      <div class="field">
        <div><h3>{t('Default performance profile')}</h3><p class="faint small">{t('Eco is practically unnoticeable, Turbo uses all cores.')}</p></div>
        <div class="seg">
          {#each ['eco', 'balanced', 'turbo'] as const as p (p)}
            <button class:on={s.profile === p} onclick={() => s && (s.profile = p as Profile)}>{profileLabel(p)}</button>
          {/each}
        </div>
      </div>
      <div class="field">
        <div><h3>{t('Look inside archives')}</h3><p class="faint small">{t('Checks the files inside ZIP, JAR, APK and Office documents (zip-bomb protected).')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.scan_archives} /><span></span></label>
      </div>
      {#if !platform.android}
      <div class="field">
        <div><h3>{t('Check running programs')}</h3><p class="faint small">{t('Quick and full scans also check the executables of all running programs.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.scan_processes} /><span></span></label>
      </div>
      <div class="field">
        <div><h3>{t('Check autostart entries')}</h3><p class="faint small">{t('Quick and full scans also check everything that starts automatically (run keys, services, tasks).')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.scan_autostart} /><span></span></label>
      </div>
      {/if}
      <div class="field">
        <div><h3>{t('YARA rules')}</h3><p class="faint small">{t('Recognises malware families by their patterns, also modified variants. Only programs, scripts and documents are checked.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.yara} /><span></span></label>
      </div>
      <div class="field">
        <div><h3>{t('ClamAV patterns')}</h3><p class="faint small">{t('Maximum number of ClamAV pattern signatures used as rules (only with ClamAV files). 10,000 ≈ 35 MB RAM during a scan; 0 = off.')}</p></div>
        <div class="row num"><input class="input" type="number" min="0" max="200000" step="1000" bind:value={s.clamav_pattern_limit} /></div>
      </div>
      <div class="field">
        <div><h3>{t('Heuristics')}</h3><p class="faint small">{t('Detects masquerading tricks such as "Invoice.pdf.exe" or reversed file extensions.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.heuristics} /><span></span></label>
      </div>
      <div class="field">
        <div><h3>{t('Maximum file size')}</h3><p class="faint small">{t('Larger files (e.g. VM images) are skipped.')}</p></div>
        <div class="row num"><input class="input" type="number" min="1" max="65536" bind:value={s.max_file_size_mb} /><span class="faint">MB</span></div>
      </div>
      <div class="field col">
        <div class="row between">
          <div><h3>{t('Exclusions')}</h3><p class="faint small">{t('These folders are never scanned.')}</p></div>
          <button class="btn sm" onclick={addExclude}><Icon name="plus" size={15} /> {t('Folder')}</button>
        </div>
        {#each s.excludes as e (e)}
          <div class="row ex"><Icon name="folder" size={15} /><span class="mono">{e}</span><span class="spacer"></span>
            <button class="btn ghost sm" aria-label={t('Remove')} onclick={() => s && (s.excludes = s.excludes.filter((x) => x !== e))}><Icon name="x" size={14} /></button>
          </div>
        {/each}
      </div>
    </section>

    {#if platform.android}
    <section class="card group">
      <h2>{t('Automatic scans')}</h2>
      <div class="field">
        <div><h3>{t('Background scan of your apps')}</h3><p class="faint small">{t('Runs with the gentle Eco profile when the battery is not low; signatures are refreshed on Wi-Fi.')}</p></div>
        <div class="seg">
          {#each [['off', 'Off'], ['daily', 'Daily'], ['weekly', 'Weekly']] as const as [id, label] (id)}
            <button class:on={s.schedule.interval === id} onclick={() => s && (s.schedule.interval = id)}>{t(label)}</button>
          {/each}
        </div>
      </div>
    </section>
    {/if}

    {#if !platform.android}
    <section class="card group">
      <h2>{t('Background & schedule')}</h2>
      <div class="field">
        <div><h3>{platform.windows ? t('Start with Windows') : t('Start automatically after login')}</h3><p class="faint small">{t('Starts minimized to the tray. While in the tray, LTS uses only a few MB of RAM.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.start_with_system} /><span></span></label>
      </div>
      <div class="field">
        <div><h3>{t('Keep running in the tray when closed')}</h3><p class="faint small">{t('Needed for scheduled scans and automatic updates. Quit via the tray icon.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.close_to_tray} /><span></span></label>
      </div>
      <div class="field">
        <div><h3>{t('Scheduled scan')}</h3><p class="faint small">{t('Runs with the gentle Eco profile; missed scans are caught up.')}</p></div>
        <div class="row sched">
          <div class="seg">
            {#each [['off', 'Off'], ['daily', 'Daily'], ['weekly', 'Weekly']] as const as [id, label] (id)}
              <button class:on={s.schedule.interval === id} onclick={() => s && (s.schedule.interval = id)}>{t(label)}</button>
            {/each}
          </div>
          {#if s.schedule.interval !== 'off'}
            <div class="seg">
              {#each [['quick', 'Quick'], ['full', 'Full']] as const as [id, label] (id)}
                <button class:on={s.schedule.kind === id} onclick={() => s && (s.schedule.kind = id)}>{t(label)}</button>
              {/each}
            </div>
            <select class="input hour" bind:value={s.schedule.hour}>
              {#each hours as h (h)}<option value={h}>{t('from {h}:00', { h: String(h).padStart(2, '0') })}</option>{/each}
            </select>
          {/if}
        </div>
      </div>
      <div class="field">
        <div><h3>{t('Notifications')}</h3><p class="faint small">{t('Show a notification when a background scan finds something.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.notifications} /><span></span></label>
      </div>
    </section>
    {/if}

    <section class="card group">
      <h2>{t('Database')}</h2>
      <div class="field">
        <div><h3>{t('Update automatically')}</h3><p class="faint small">{t('On start-up, if the signatures are older than 24 hours.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.auto_update} /><span></span></label>
      </div>
      <div class="field col">
        <div><h3>abuse.ch Auth-Key</h3><p class="faint small">{t('Free at auth.abuse.ch (e.g. sign in with GitHub). Only ever sent to abuse.ch.')}</p></div>
        <input class="input mono" type="password" autocomplete="off" placeholder={t('Paste Auth-Key')} value={s.abuse_ch_auth_key ?? ''} oninput={(e) => s && (s.abuse_ch_auth_key = e.currentTarget.value.trim() || null)} />
      </div>
      <div class="field col">
        <div><h3>{t('ClamAV mirror (optional)')}</h3><p class="faint small">{t('URL of a private mirror serving main.cvd and daily.cvd, e.g. from cvdupdate serve.')}</p></div>
        <input class="input mono" placeholder="http://192.168.1.10:8000" value={s.clamav_mirror ?? ''} oninput={(e) => s && (s.clamav_mirror = e.currentTarget.value.trim() || null)} />
      </div>
    </section>

    {#if !platform.android}
    <section class="card group">
      <h2>{t('Updates')}</h2>
      <div class="field">
        <div>
          <h3>LTS {app.overview?.version ?? ''}</h3>
          <p class="faint small">
            {#if managed}
              {t('Updates come with your system (NixOS).')}
            {:else if app.appUpdate.available}
              {t('Version {v} is available.', { v: app.appUpdate.available.version })}
            {:else if app.appUpdate.error}
              {t('Check failed: {e}', { e: app.appUpdate.error })}
            {:else if app.appUpdate.checked}
              {t("You're running the latest version.")}
            {:else}
              {t('Checked automatically at start-up and every 6 hours.')}
            {/if}
          </p>
        </div>
        {#if managed}
        {:else if app.appUpdate.available}
          <button class="btn primary" onclick={installAppUpdate} disabled={app.appUpdate.installing || app.scan.running}>
            {#if app.appUpdate.installing}<span class="spinner"></span> {t('Installing …')}{:else}<Icon name="download" /> {t('Install & restart')}{/if}
          </button>
        {:else}
          <button class="btn" onclick={checkAppUpdate} disabled={app.appUpdate.checking}>
            {#if app.appUpdate.checking}<span class="spinner"></span> {t('Checking …')}{:else}<Icon name="refresh" /> {t('Check for updates')}{/if}
          </button>
        {/if}
      </div>
      {#if !managed}
      <div class="field">
        <div><h3>{t('Install updates automatically')}</h3><p class="faint small">{t('New releases are downloaded, verified by signature and installed – never during a running scan.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.auto_install_updates} /><span></span></label>
      </div>
      {/if}
    </section>
    {/if}

    <section class="card group">
      <h2>{t('Appearance')}</h2>
      <div class="field">
        <div><h3>{t('Language')}</h3><p class="faint small">{t('Follows the system language by default.')}</p></div>
        <div class="seg">
          {#each langs as l (l.id)}
            <button class:on={s.language === l.id} onclick={() => s && (s.language = l.id)}>{l.id === 'auto' ? t(l.label) : l.label}</button>
          {/each}
        </div>
      </div>
      <div class="field">
        <div><h3>{t('Animations')}</h3><p class="faint small">{t('GPU-accelerated and only during active operations. The system setting "reduce animations" is always respected.')}</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.animations} /><span></span></label>
      </div>
      <div class="field">
        <div><h3>{t('Welcome screen')}</h3><p class="faint small">{t('Language, abuse.ch key, permissions and automatic scans in one place.')}</p></div>
        <button class="btn sm" onclick={() => app.settings && saveSettings({ ...app.settings, onboarded: false }, true)}>{t('Show again')}</button>
      </div>
    </section>

    <section class="card group about">
      <h2>{t('About LTS')}</h2>
      <div class="field">
        <div>
          <h3>LTS – Lightweight Threat Scanner {app.overview ? `v${app.overview.version}` : ''}</h3>
          <p class="faint small selectable">© 2026 Marvin Ramm. {t('All rights reserved.')}</p>
        </div>
      </div>
      <div class="field">
        <div>
          <h3>{t('License')}</h3>
          <p class="faint small">
            PolyForm Noncommercial 1.0.0 – {t('free for private use; changes may be shared if the author is credited. Commercial use only with a separate license by agreement with the author.')}
          </p>
          <p class="faint small mono selectable">github.com/marvinramm/LTS-Lightweight-Threat-Scanner</p>
        </div>
      </div>
      <details class="notices">
        <summary>{t('Open-source licenses')}</summary>
        <pre class="faint small selectable">{notices}</pre>
      </details>
    </section>
  </div>
{/if}

<style>
  .head { margin-bottom: 22px; }
  .group { display: flex; flex-direction: column; gap: 4px; }
  .group h2 { margin-bottom: 8px; }
  .field { display: flex; align-items: center; justify-content: space-between; gap: 24px; padding: 14px 0; border-top: 1px solid var(--border); }
  .field.col { flex-direction: column; align-items: stretch; gap: 10px; }
  .num .input { width: 110px; }
  .notices { padding: 14px 0; border-top: 1px solid var(--border); }
  .notices summary { cursor: pointer; }
  .notices pre { max-height: 360px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
  .ex { padding: 6px 10px; background: var(--bg-2); border-radius: 8px; color: var(--text-2); }
  .sched { flex-wrap: wrap; justify-content: flex-end; }

  @media (max-width: 640px) {
    .head { flex-wrap: wrap; gap: 12px; }
    .field { flex-wrap: wrap; gap: 10px 16px; }
    .field > div:first-child { flex: 1 1 200px; min-width: 0; }
    .field > .seg, .sched { width: 100%; justify-content: stretch; }
    .sched .seg { width: 100%; }
    .hour { width: 100%; }
  }
  .hour { width: auto; height: 40px; }
</style>
