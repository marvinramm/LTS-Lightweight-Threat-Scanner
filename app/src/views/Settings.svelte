<script lang="ts">
  import { open } from '@tauri-apps/plugin-dialog';
  import Icon from '../lib/Icon.svelte';
  import { app, checkAppUpdate, installAppUpdate, saveSettings } from '../lib/store.svelte';
  import { profileLabel } from '../lib/format';
  import type { Profile, Settings } from '../lib/api';

  // local working copy, saved explicitly
  let s = $state<Settings | null>(app.settings ? structuredClone($state.snapshot(app.settings)) : null);
  $effect(() => {
    if (!s && app.settings) s = structuredClone($state.snapshot(app.settings));
  });
  const dirty = $derived(JSON.stringify(s) !== JSON.stringify(app.settings));

  async function addExclude() {
    const sel = await open({ directory: true, multiple: true, title: 'Exclude folders from scanning' });
    if (!sel || !s) return;
    const list = Array.isArray(sel) ? sel : [sel];
    s.excludes = [...new Set([...s.excludes, ...list])];
  }
</script>

<header class="row between head">
  <div>
    <h1>Settings</h1>
    <p class="muted">Performance, data sources and appearance</p>
  </div>
  <button class="btn primary" disabled={!dirty || !s} onclick={() => s && saveSettings($state.snapshot(s) as Settings)}>
    <Icon name="check" /> Save
  </button>
</header>

{#if s}
  <div class="stack">
    <section class="card group">
      <h2>Scanning</h2>
      <div class="field">
        <div><h3>Default performance profile</h3><p class="faint small">Eco is practically unnoticeable, Turbo uses all cores.</p></div>
        <div class="seg">
          {#each ['eco', 'balanced', 'turbo'] as const as p (p)}
            <button class:on={s.profile === p} onclick={() => s && (s.profile = p as Profile)}>{profileLabel[p]}</button>
          {/each}
        </div>
      </div>
      <div class="field">
        <div><h3>Maximum file size</h3><p class="faint small">Larger files (e.g. VM images) are skipped.</p></div>
        <div class="row num"><input class="input" type="number" min="1" max="65536" bind:value={s.max_file_size_mb} /><span class="faint">MB</span></div>
      </div>
      <div class="field">
        <div><h3>Heuristics</h3><p class="faint small">Detects masquerading tricks such as "Invoice.pdf.exe" or reversed file extensions.</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.heuristics} /><span></span></label>
      </div>
      <div class="field col">
        <div class="row between">
          <div><h3>Exclusions</h3><p class="faint small">These folders are never scanned.</p></div>
          <button class="btn sm" onclick={addExclude}><Icon name="plus" size={15} /> Folder</button>
        </div>
        {#each s.excludes as e (e)}
          <div class="row ex"><Icon name="folder" size={15} /><span class="mono">{e}</span><span class="spacer"></span>
            <button class="btn ghost sm" aria-label="Remove" onclick={() => s && (s.excludes = s.excludes.filter((x) => x !== e))}><Icon name="x" size={14} /></button>
          </div>
        {/each}
      </div>
    </section>

    <section class="card group">
      <h2>Database</h2>
      <div class="field">
        <div><h3>Update automatically</h3><p class="faint small">On start-up, if the signatures are older than 24 hours.</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.auto_update} /><span></span></label>
      </div>
      <div class="field col">
        <div><h3>abuse.ch Auth-Key</h3><p class="faint small">Free at <span class="mono">auth.abuse.ch</span> (e.g. sign in with GitHub). Only ever sent to abuse.ch.</p></div>
        <input class="input mono" type="password" autocomplete="off" placeholder="Paste Auth-Key" value={s.abuse_ch_auth_key ?? ''} oninput={(e) => s && (s.abuse_ch_auth_key = e.currentTarget.value.trim() || null)} />
      </div>
      <div class="field col">
        <div><h3>ClamAV mirror (optional)</h3><p class="faint small">URL of a private mirror serving main.cvd and daily.cvd, e.g. from <span class="mono">cvdupdate serve</span>.</p></div>
        <input class="input mono" placeholder="http://192.168.1.10:8000" value={s.clamav_mirror ?? ''} oninput={(e) => s && (s.clamav_mirror = e.currentTarget.value.trim() || null)} />
      </div>
    </section>

    <section class="card group">
      <h2>Updates</h2>
      <div class="field">
        <div>
          <h3>LTS {app.overview?.version ?? ''}</h3>
          <p class="faint small">
            {#if app.appUpdate.available}
              Version {app.appUpdate.available.version} is available.
            {:else if app.appUpdate.error}
              Check failed: {app.appUpdate.error}
            {:else if app.appUpdate.checked}
              You're running the latest version.
            {:else}
              Checked automatically at start-up and every 6 hours.
            {/if}
          </p>
        </div>
        {#if app.appUpdate.available}
          <button class="btn primary" onclick={installAppUpdate} disabled={app.appUpdate.installing || app.scan.running}>
            {#if app.appUpdate.installing}<span class="spinner"></span> Installing …{:else}<Icon name="download" /> Install & restart{/if}
          </button>
        {:else}
          <button class="btn" onclick={checkAppUpdate} disabled={app.appUpdate.checking}>
            {#if app.appUpdate.checking}<span class="spinner"></span> Checking …{:else}<Icon name="refresh" /> Check for updates{/if}
          </button>
        {/if}
      </div>
      <div class="field">
        <div><h3>Install updates automatically</h3><p class="faint small">New releases are downloaded, verified by signature and installed – never during a running scan.</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.auto_install_updates} /><span></span></label>
      </div>
    </section>

    <section class="card group">
      <h2>Appearance</h2>
      <div class="field">
        <div><h3>Animations</h3><p class="faint small">GPU-accelerated and only during active operations. The system setting "reduce animations" is always respected.</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.animations} /><span></span></label>
      </div>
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
  .ex { padding: 6px 10px; background: var(--bg-2); border-radius: 8px; color: var(--text-2); }
</style>
