<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from './lib/Icon.svelte';
  import { app, dismissToast, go, init, installAppUpdate, type View } from './lib/store.svelte';
  import { ago } from './lib/format';
  import { t } from './lib/i18n.svelte';
  import logo from './assets/logo.svg';
  import Dashboard from './views/Dashboard.svelte';
  import Scan from './views/Scan.svelte';
  import Audit from './views/Audit.svelte';
  import Network from './views/Network.svelte';
  import Quarantine from './views/Quarantine.svelte';
  import Database from './views/Database.svelte';
  import SettingsView from './views/Settings.svelte';
  import Welcome from './views/Welcome.svelte';

  const nav: { id: View; label: string; icon: string }[] = [
    { id: 'dashboard', label: 'Overview', icon: 'dashboard' },
    { id: 'scan', label: 'Scan', icon: 'scan' },
    { id: 'audit', label: 'Vulnerabilities', icon: 'audit' },
    { id: 'network', label: 'Network', icon: 'wifi' },
    { id: 'quarantine', label: 'Quarantine', icon: 'quarantine' },
    { id: 'database', label: 'Database', icon: 'database' },
    { id: 'settings', label: 'Settings', icon: 'settings' },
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

{#if app.settings && !app.settings.onboarded}
  <Welcome />
{:else}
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
        <button class="nav-item" class:active={app.view === n.id} onclick={() => go(n.id)} title={t(n.label)}>
          <Icon name={n.icon} />
          <span class="label">{t(n.label)}</span>
          {#if (n.id === 'scan' && app.scan.running) || (n.id === 'network' && app.net.running)}
            <span class="live" aria-label={t('Scan running')}></span>
          {:else if n.id === 'quarantine' && app.overview?.quarantine_count}
            <span class="count">{app.overview.quarantine_count}</span>
          {/if}
        </button>
      {/each}
    </nav>

    <div class="spacer"></div>

    <button class="db-status {dbState}" onclick={() => go('database')} title={t('Signature database')}>
      <span class="dot"></span>
      <span class="label">
        {#if app.update.running}
          {t('Updating …')}
        {:else if dbState === 'danger'}
          {t('No database')}
        {:else}
          {t('Signatures {ago}', { ago: ago(app.overview?.db.created_unix ?? 0) })}
        {/if}
      </span>
    </button>
    <div class="version label">v{app.overview?.version ?? '…'}</div>
  </aside>

  <main class="scroll">
    {#if app.appUpdate.available}
      {@const u = app.appUpdate}
      <div class="update-banner enter">
        <Icon name="download" size={18} />
        <span>
          {#if u.installing}
            {t('Installing LTS {v} …', { v: u.available?.version ?? '' })}
            {#if u.progress?.total}{Math.round((u.progress.downloaded / u.progress.total) * 100)} %{/if}
          {:else}
            <strong>LTS</strong> {t('{v} is available (installed: {cur}).', { v: u.available?.version ?? '', cur: u.available?.current_version ?? '' })}
          {/if}
        </span>
        <span class="spacer"></span>
        {#if u.installing}
          <span class="spinner"></span>
        {:else}
          <button class="btn sm primary" onclick={installAppUpdate} disabled={app.scan.running || app.update.running}>
            {t('Install & restart')}
          </button>
        {/if}
      </div>
    {/if}
    {#key app.view}
      <div class="view enter">
        {#if app.view === 'dashboard'}<Dashboard />
        {:else if app.view === 'scan'}<Scan />
        {:else if app.view === 'audit'}<Audit />
        {:else if app.view === 'network'}<Network />
        {:else if app.view === 'quarantine'}<Quarantine />
        {:else if app.view === 'database'}<Database />
        {:else}<SettingsView />
        {/if}
      </div>
    {/key}
  </main>

</div>
{/if}

<div class="toasts" aria-live="polite">
    {#each app.toasts as t (t.id)}
      <button class="toast {t.kind}" onclick={() => dismissToast(t.id, t.view)}>
        <Icon name={t.kind === 'ok' ? 'check' : t.kind === 'info' ? 'info' : 'alert'} size={16} />
        <span>{t.text}</span>
      </button>
    {/each}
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

  .update-banner {
    display: flex; align-items: center; gap: 12px; max-width: 1160px; margin: 0 auto 20px;
    padding: 10px 14px; border-radius: 12px; color: var(--accent);
    background: var(--accent-soft); border: 1px solid rgba(52, 245, 200, 0.35);
  }
  .update-banner span { color: var(--text); }
  /* compact notifications at the top; tap to dismiss (or to open the related page) */
  .toasts {
    position: fixed; top: 14px; left: 50%; transform: translateX(-50%); z-index: 50;
    display: flex; flex-direction: column; align-items: center; gap: 6px; width: max-content; max-width: min(460px, calc(100vw - 24px));
  }
  .toast {
    display: flex; gap: 8px; align-items: center; padding: 7px 12px; border-radius: 99px; max-width: 100%;
    background: var(--surface-2); border: 1px solid var(--border-strong); box-shadow: 0 8px 22px rgba(0, 0, 0, 0.35);
    animation: drop 0.25s var(--ease); font: 600 12.5px var(--font); cursor: pointer; text-align: left;
  }
  .toast span { overflow: hidden; text-overflow: ellipsis; display: -webkit-box; -webkit-line-clamp: 2; line-clamp: 2; -webkit-box-orient: vertical; }
  .toast :global(svg) { flex: none; }
  @keyframes drop { from { opacity: 0; transform: translateY(-8px); } }
  .toast.ok { color: var(--ok); }
  .toast.warn { color: var(--warn); }
  .toast.error { color: var(--danger); }
  .toast.info { color: var(--info); }
  .toast span { color: var(--text); }

  /* phones: the sidebar becomes a bottom tab bar */
  @media (max-width: 640px) {
    .shell { grid-template-columns: minmax(0, 1fr); grid-template-rows: minmax(0, 1fr) auto; }
    aside {
      grid-row: 2; flex-direction: row; padding: 6px 6px calc(6px + env(safe-area-inset-bottom)); gap: 0;
      border-right: 0; border-top: 1px solid var(--border);
    }
    .brand, .spacer, .db-status, .version { display: none !important; }
    nav { flex-direction: row; width: 100%; justify-content: space-around; }
    .nav-item { flex-direction: column; height: 52px; gap: 3px; padding: 0 2px; font-size: 10px; flex: 1 1 0; min-width: 0; justify-content: center; }
    .count { position: absolute; top: 2px; left: 55%; margin: 0; min-width: 16px; height: 16px; font-size: 10px; display: grid !important; }
    /* 7 tabs: only the active one is labelled */
    .nav-item .label { display: none !important; }
    .nav-item.active { flex-grow: 1.8; }
    .nav-item.active .label { display: block !important; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 100%; }
    .nav-item.active::before { left: 20%; right: 20%; top: -6px; bottom: auto; width: auto; height: 3px; border-radius: 0 0 3px 3px; }
    main { padding: 18px 16px 24px; padding-top: calc(18px + env(safe-area-inset-top)); }
    .toasts { top: calc(8px + env(safe-area-inset-top)); }
  }

  @media (min-width: 641px) and (max-width: 1000px) {
    .shell { grid-template-columns: 72px 1fr; }
    .brand-text, .label, .count { display: none; }
    .brand { justify-content: center; padding: 4px 0 20px; }
    .nav-item { justify-content: center; padding: 0; }
    .live { position: absolute; top: 9px; right: 12px; }
    .db-status { justify-content: center; }
    main { padding: 24px; }
  }
</style>
