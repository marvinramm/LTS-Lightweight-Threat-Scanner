<script lang="ts">
  import { open } from '@tauri-apps/plugin-dialog';
  import Icon from '../lib/Icon.svelte';
  import { app, saveSettings } from '../lib/store.svelte';
  import { profileLabel } from '../lib/format';
  import type { Profile, Settings } from '../lib/api';

  // lokale Arbeitskopie, gespeichert wird explizit
  let s = $state<Settings | null>(app.settings ? structuredClone($state.snapshot(app.settings)) : null);
  $effect(() => {
    if (!s && app.settings) s = structuredClone($state.snapshot(app.settings));
  });
  const dirty = $derived(JSON.stringify(s) !== JSON.stringify(app.settings));

  async function addExclude() {
    const sel = await open({ directory: true, multiple: true, title: 'Ordner vom Scan ausschließen' });
    if (!sel || !s) return;
    const list = Array.isArray(sel) ? sel : [sel];
    s.excludes = [...new Set([...s.excludes, ...list])];
  }
</script>

<header class="row between head">
  <div>
    <h1>Einstellungen</h1>
    <p class="muted">Leistung, Datenquellen und Darstellung</p>
  </div>
  <button class="btn primary" disabled={!dirty || !s} onclick={() => s && saveSettings($state.snapshot(s) as Settings)}>
    <Icon name="check" /> Speichern
  </button>
</header>

{#if s}
  <div class="stack">
    <section class="card group">
      <h2>Scannen</h2>
      <div class="field">
        <div><h3>Standard-Leistungsprofil</h3><p class="faint small">Eco ist praktisch unbemerkbar, Turbo nutzt alle Kerne.</p></div>
        <div class="seg">
          {#each ['eco', 'balanced', 'turbo'] as const as p (p)}
            <button class:on={s.profile === p} onclick={() => s && (s.profile = p as Profile)}>{profileLabel[p]}</button>
          {/each}
        </div>
      </div>
      <div class="field">
        <div><h3>Maximale Dateigröße</h3><p class="faint small">Größere Dateien (z. B. VM-Images) werden übersprungen.</p></div>
        <div class="row num"><input class="input" type="number" min="1" max="65536" bind:value={s.max_file_size_mb} /><span class="faint">MB</span></div>
      </div>
      <div class="field">
        <div><h3>Heuristiken</h3><p class="faint small">Erkennt Tarntricks wie „Rechnung.pdf.exe“ oder umgedrehte Dateiendungen.</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.heuristics} /><span></span></label>
      </div>
      <div class="field col">
        <div class="row between">
          <div><h3>Ausnahmen</h3><p class="faint small">Diese Ordner werden nie gescannt.</p></div>
          <button class="btn sm" onclick={addExclude}><Icon name="plus" size={15} /> Ordner</button>
        </div>
        {#each s.excludes as e (e)}
          <div class="row ex"><Icon name="folder" size={15} /><span class="mono">{e}</span><span class="spacer"></span>
            <button class="btn ghost sm" aria-label="Entfernen" onclick={() => s && (s.excludes = s.excludes.filter((x) => x !== e))}><Icon name="x" size={14} /></button>
          </div>
        {/each}
      </div>
    </section>

    <section class="card group">
      <h2>Datenbank</h2>
      <div class="field">
        <div><h3>Automatisch aktualisieren</h3><p class="faint small">Beim Start, wenn die Signaturen älter als 24 Stunden sind.</p></div>
        <label class="switch"><input type="checkbox" bind:checked={s.auto_update} /><span></span></label>
      </div>
      <div class="field col">
        <div><h3>abuse.ch Auth-Key</h3><p class="faint small">Kostenlos unter <span class="mono">auth.abuse.ch</span> (Login z. B. per GitHub). Wird nur an abuse.ch gesendet.</p></div>
        <input class="input mono" type="password" autocomplete="off" placeholder="Auth-Key einfügen" value={s.abuse_ch_auth_key ?? ''} oninput={(e) => s && (s.abuse_ch_auth_key = e.currentTarget.value.trim() || null)} />
      </div>
      <div class="field col">
        <div><h3>ClamAV-Mirror (optional)</h3><p class="faint small">URL eines eigenen Mirrors mit main.cvd und daily.cvd, z. B. von <span class="mono">cvdupdate serve</span>.</p></div>
        <input class="input mono" placeholder="http://192.168.1.10:8000" value={s.clamav_mirror ?? ''} oninput={(e) => s && (s.clamav_mirror = e.currentTarget.value.trim() || null)} />
      </div>
    </section>

    <section class="card group">
      <h2>Darstellung</h2>
      <div class="field">
        <div><h3>Animationen</h3><p class="faint small">GPU-beschleunigt und nur während aktiver Vorgänge. Die Systemeinstellung „Animationen reduzieren“ wird immer beachtet.</p></div>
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
