<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from './lib/Icon.svelte';
  import { app, go, init, type View } from './lib/store.svelte';
  import { ago } from './lib/format';
  import logo from './assets/logo.svg';
  import Dashboard from './views/Dashboard.svelte';
  import Scan from './views/Scan.svelte';
  import Audit from './views/Audit.svelte';
  import Quarantine from './views/Quarantine.svelte';
  import Database from './views/Database.svelte';
  import SettingsView from './views/Settings.svelte';

  const nav: { id: View; label: string; icon: string }[] = [
    { id: 'dashboard', label: 'Übersicht', icon: 'dashboard' },
    { id: 'scan', label: 'Scannen', icon: 'scan' },
    { id: 'audit', label: 'Schwachstellen', icon: 'audit' },
    { id: 'quarantine', label: 'Quarantäne', icon: 'quarantine' },
    { id: 'database', label: 'Datenbank', icon: 'database' },
    { id: 'settings', label: 'Einstellungen', icon: 'settings' },
  ];

  onMount(() => {
    init();
  });

  const dbAgeH = $derived(app.overview ? (Date.now() / 1000 - app.overview.db.created_unix) / 3600 : 0);
  const dbState = $derived(
    !app.overview || app.overview.db.sha256_count + app.overview.db.md5_count === 0
      ? 'danger'
      : dbAgeH > 72
        ? 'warn'
        : 'ok',
  );
</script>

<div class="shell">
  <aside>
    <div class="brand">
      <img src={logo} alt="" width="34" height="34" />
      <div class="brand-text">
        <strong>LTS</strong>
        <span>Lightweight Threat Scanner</span>
      </div>
    </div>

    <nav>
      {#each nav as n (n.id)}
        <button class="nav-item" class:active={app.view === n.id} onclick={() => go(n.id)} title={n.label}>
          <Icon name={n.icon} />
          <span class="label">{n.label}</span>
          {#if n.id === 'scan' && app.scan.running}
            <span class="live" aria-label="Scan läuft"></span>
          {:else if n.id === 'quarantine' && app.overview?.quarantine_count}
            <span class="count">{app.overview.quarantine_count}</span>
          {/if}
        </button>
      {/each}
    </nav>

    <div class="spacer"></div>

    <button class="db-status {dbState}" onclick={() => go('database')} title="Signaturdatenbank">
      <span class="dot"></span>
      <span class="label">
        {#if app.update.running}
          Aktualisiere …
        {:else if dbState === 'danger'}
          Keine Datenbank
        {:else}
          Signaturen {ago(app.overview?.db.created_unix ?? 0)}
        {/if}
      </span>
    </button>
    <div class="version label">v{app.overview?.version ?? '…'}</div>
  </aside>

  <main class="scroll">
    {#key app.view}
      <div class="view enter">
        {#if app.view === 'dashboard'}<Dashboard />
        {:else if app.view === 'scan'}<Scan />
        {:else if app.view === 'audit'}<Audit />
        {:else if app.view === 'quarantine'}<Quarantine />
        {:else if app.view === 'database'}<Database />
        {:else}<SettingsView />
        {/if}
      </div>
    {/key}
  </main>

  <div class="toasts" aria-live="polite">
    {#each app.toasts as t (t.id)}
      <div class="toast {t.kind}">
        <Icon name={t.kind === 'ok' ? 'check' : t.kind === 'info' ? 'info' : 'alert'} size={18} />
        <span>{t.text}</span>
      </div>
    {/each}
  </div>
</div>

<style>
  .shell { display: grid; grid-template-columns: 236px 1fr; height: 100%; }

  aside {
    display: flex; flex-direction: column; gap: 6px;
    padding: 18px 12px 14px;
    background: linear-gradient(180deg, #0c1324 0%, #090e1a 100%);
    border-right: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 11px; padding: 4px 8px 20px; }
  .brand-text { display: flex; flex-direction: column; line-height: 1.15; }
  .brand-text strong { font-size: 17px; letter-spacing: 0.06em; }
  .brand-text span { font-size: 11px; color: var(--text-3); }

  nav { display: flex; flex-direction: column; gap: 3px; }
  .nav-item {
    position: relative; display: flex; align-items: center; gap: 12px;
    height: 42px; padding: 0 12px; border: 0; border-radius: 10px;
    background: transparent; color: var(--text-2); font: 600 13.5px var(--font);
    cursor: pointer; text-align: left;
    transition: background-color 0.15s, color 0.15s;
  }
  .nav-item:hover { background: var(--surface); color: var(--text); }
  .nav-item.active { background: var(--surface-2); color: var(--text); }
  .nav-item.active::before {
    content: ''; position: absolute; left: -12px; top: 10px; bottom: 10px; width: 3px;
    border-radius: 0 3px 3px 0; background: var(--accent-grad);
    animation: pop 0.25s var(--ease);
  }
  .nav-item:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .count {
    margin-left: auto; min-width: 20px; height: 20px; padding: 0 6px; border-radius: 99px;
    background: var(--danger-soft); color: var(--danger); font-size: 11px; display: grid; place-items: center;
  }
  .live { margin-left: auto; width: 8px; height: 8px; border-radius: 50%; background: var(--accent); position: relative; }
  .live::after { content: ''; position: absolute; inset: 0; border-radius: 50%; background: var(--accent); animation: ping 1.6s ease-out infinite; }

  .db-status {
    display: flex; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 10px;
    border: 1px solid var(--border); background: var(--surface); color: var(--text-2);
    font: 600 12px var(--font); cursor: pointer; text-align: left;
  }
  .db-status:hover { border-color: var(--border-strong); color: var(--text); }
  .db-status .dot { width: 8px; height: 8px; border-radius: 50%; flex: none; }
  .db-status.ok .dot { background: var(--ok); }
  .db-status.warn .dot { background: var(--warn); }
  .db-status.danger .dot { background: var(--danger); }
  .version { text-align: center; color: var(--text-3); font-size: 11px; padding-top: 6px; }

  main { padding: 30px 34px 40px; min-width: 0; }
  .view { max-width: 1160px; margin: 0 auto; }

  .toasts { position: fixed; right: 20px; bottom: 20px; display: flex; flex-direction: column; gap: 10px; z-index: 50; max-width: 420px; }
  .toast {
    display: flex; gap: 10px; align-items: flex-start; padding: 12px 14px; border-radius: 12px;
    background: var(--surface-2); border: 1px solid var(--border-strong); box-shadow: 0 12px 32px rgba(0, 0, 0, 0.4);
    animation: enter 0.3s var(--ease); font-weight: 550;
  }
  .toast.ok { color: var(--ok); }
  .toast.warn { color: var(--warn); }
  .toast.error { color: var(--danger); }
  .toast.info { color: var(--info); }
  .toast span { color: var(--text); }

  @media (max-width: 1000px) {
    .shell { grid-template-columns: 72px 1fr; }
    .brand-text, .label, .count { display: none; }
    .brand { justify-content: center; padding: 4px 0 20px; }
    .nav-item { justify-content: center; padding: 0; }
    .live { position: absolute; top: 9px; right: 12px; }
    .db-status { justify-content: center; }
    main { padding: 24px; }
  }
</style>
