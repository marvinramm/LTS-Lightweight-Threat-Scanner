<script lang="ts">
  // "Where does my data go?" – desktop: live connections per program; Android: data usage per app.
  import { onMount } from 'svelte';
  import Icon from '../lib/Icon.svelte';
  import { api, type ConnectionReport, type Traffic } from '../lib/api';
  import { platform, toast } from '../lib/store.svelte';
  import { bytes, dateTime } from '../lib/format';
  import { t } from '../lib/i18n.svelte';

  let conn = $state<ConnectionReport | null>(null);
  let traffic = $state<Traffic | null>(null);
  let loading = $state(false);
  let open = $state<Record<string, boolean>>({});
  let showLan = $state(false);

  async function load() {
    loading = true;
    try {
      if (platform.android) traffic = await api.appTraffic();
      else conn = await api.listConnections();
    } catch (e) {
      toast('error', String(e));
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
    // coming back from the Android settings page → reload
    const onVisible = () => !document.hidden && platform.android && traffic && !traffic.permission && load();
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  });

  const programs = $derived(
    (conn?.programs ?? []).filter((p) => showLan || p.internet > 0).map((p) => ({
      ...p,
      remotes: showLan ? p.remotes : p.remotes.filter((r) => r.scope === 'internet'),
    })),
  );
  const maxOrg = $derived(Math.max(1, ...(conn?.orgs ?? []).map((o) => o[1])));

  const apps = $derived(
    [...(traffic?.apps ?? [])]
      .map((a) => ({ ...a, total: a.rxWifi + a.txWifi + a.rxMobile + a.txMobile, sent: a.txWifi + a.txMobile, recv: a.rxWifi + a.rxMobile }))
      .sort((a, b) => b.total - a.total),
  );
  const maxApp = $derived(Math.max(1, ...apps.map((a) => a.total)));
  const sum = (k: 'sent' | 'recv') => apps.reduce((s, a) => s + a[k], 0);

  const scopeLabel = { local: 'This device', lan: 'Local network', internet: 'Internet' } as const;
</script>

<div class="row between head">
  <p class="muted small">
    {#if platform.android}
      {t('Which apps sent and received how much data in the last 24 hours.')}
    {:else}
      {t('Which programs are connected right now – and to whom.')}
    {/if}
  </p>
  <button class="btn sm" onclick={load} disabled={loading}>
    {#if loading}<span class="spinner"></span>{:else}<Icon name="refresh" size={15} />{/if}
    {t('Refresh')}
  </button>
</div>

{#if platform.android}
  {#if traffic && !traffic.permission}
    <section class="card perm enter">
      <Icon name="key" />
      <div>
        <strong>{t('Usage access needed')}</strong>
        <p class="muted small">{t('Android only shares the data usage per app with apps that have usage access. Turn it on for LTS in the list that opens.')}</p>
      </div>
      <button class="btn sm primary" onclick={() => api.requestPermission('usage')}>{t('Allow')}</button>
    </section>
  {:else if traffic}
    <section class="card summary enter">
      <div><span class="k"><Icon name="upload" size={14} /> {t('Sent')}</span><strong>{bytes(sum('sent'))}</strong></div>
      <div><span class="k"><Icon name="download" size={14} /> {t('Received')}</span><strong>{bytes(sum('recv'))}</strong></div>
      <div><span class="k"><Icon name="dashboard" size={14} /> {t('Apps')}</span><strong>{apps.length}</strong></div>
    </section>
    <ul class="list stagger">
      {#each apps as a, i (a.package + a.label)}
        <li class="card app" style="--i:{Math.min(i, 20)}">
          <div class="row between">
            <strong class="ellipsis">{a.label}</strong>
            <span class="mono small">{bytes(a.total)}</span>
          </div>
          <div class="meter"><i class="wifi" style:width="{((a.rxWifi + a.txWifi) / maxApp) * 100}%"></i><i class="mobile" style:width="{((a.rxMobile + a.txMobile) / maxApp) * 100}%"></i></div>
          <span class="faint small">↑ {bytes(a.sent)} · ↓ {bytes(a.recv)}{#if a.rxMobile + a.txMobile}&nbsp;· {t('mobile data')} {bytes(a.rxMobile + a.txMobile)}{/if}</span>
        </li>
      {:else}
        <li class="card faint">{t('No data usage recorded yet.')}</li>
      {/each}
    </ul>
    <p class="faint small legend"><i class="dot wifi"></i> {t('Wi-Fi')} <i class="dot mobile"></i> {t('Mobile data')} · {t('Android does not let apps see the destinations of other apps – only how much data they use.')}</p>
  {/if}
{:else if conn}
  {#if conn.note}<p class="faint small">{conn.note}</p>{/if}
  <section class="card summary enter">
    <div><span class="k"><Icon name="arrows" size={14} /> {t('Connections')}</span><strong>{conn.total}</strong></div>
    <div><span class="k"><Icon name="globe" size={14} /> {t('Internet')}</span><strong>{conn.internet}</strong></div>
    <div><span class="k"><Icon name="pc" size={14} /> {t('Programs')}</span><strong>{conn.programs.filter((p) => p.internet).length}</strong></div>
  </section>

  {#if conn.orgs.length}
    <section class="card orgs enter">
      <h3>{t('Companies your data goes to')}</h3>
      {#each conn.orgs.slice(0, 8) as [org, n] (org)}
        <div class="org">
          <span class="ellipsis">{org === '?' ? t('Unknown / no name') : org}</span>
          <div class="meter"><i class="wifi" style:width="{(n / maxOrg) * 100}%"></i></div>
          <span class="mono small">{n}</span>
        </div>
      {/each}
    </section>
  {/if}

  <div class="row between bar2">
    <span class="faint small">{dateTime(conn.timestamp_unix)}</span>
    <label class="row small faint chk"><input type="checkbox" bind:checked={showLan} /> {t('Include local network')}</label>
  </div>

  <ul class="list stagger">
    {#each programs as p, i (p.program)}
      <li class="card prog" style="--i:{Math.min(i, 20)}">
        <button class="phead" onclick={() => (open[p.program] = !open[p.program])}>
          <span class="pico"><Icon name="pc" size={16} /></span>
          <strong class="ellipsis">{p.program === '?' ? t('Unknown program') : p.program}</strong>
          {#if p.remotes.some((r) => r.unusual)}<span class="chip danger">{t('unusual port')}</span>{/if}
          <span class="chip neutral">{p.remotes.length}</span>
          <Icon name={open[p.program] ? 'x' : 'plus'} size={14} />
        </button>
        {#if open[p.program]}
          <ul class="remotes">
            {#each p.remotes as r (r.ip + ':' + r.port)}
              <li>
                <div class="rmain">
                  <span class="ellipsis selectable" title={r.ip}>{r.host ?? r.ip}</span>
                  <span class="faint small mono">{r.ip}:{r.port}{r.service ? ` · ${r.service}` : ''}{r.count > 1 ? ` · ${r.count}×` : ''}</span>
                </div>
                <span class="row tags">
                  {#if r.unusual}<span class="chip danger">{t('unusual port')}</span>{/if}
                  {#if r.org}<span class="chip info">{r.org}</span>{/if}
                  <span class="chip {r.scope === 'internet' ? 'neutral' : 'ok'}">{t(scopeLabel[r.scope])}</span>
                </span>
              </li>
            {/each}
          </ul>
        {/if}
      </li>
    {:else}
      <li class="card faint">{t('No connections right now.')}</li>
    {/each}
  </ul>
{/if}

<style>
  .head { margin-bottom: 12px; gap: 12px; }
  .perm { display: flex; gap: 14px; align-items: center; color: var(--warn); }
  .perm div { flex: 1; }
  .perm strong { color: var(--text); }
  .summary { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
  .summary > div { display: flex; flex-direction: column; gap: 4px; }
  .summary strong { font-size: 22px; }
  .k { display: flex; align-items: center; gap: 6px; color: var(--text-3); font-size: 12px; font-weight: 600; }
  .orgs { margin-top: 12px; display: flex; flex-direction: column; gap: 8px; }
  .org { display: grid; grid-template-columns: minmax(0, 160px) 1fr 40px; gap: 10px; align-items: center; }
  .org .mono { text-align: right; }
  .meter { height: 6px; border-radius: 99px; background: var(--surface-3); display: flex; overflow: hidden; }
  .meter i { display: block; height: 100%; }
  .meter i.wifi { background: var(--accent-grad); }
  .meter i.mobile { background: var(--warn); }
  .bar2 { margin: 16px 0 8px; gap: 10px; flex-wrap: wrap; }
  .chk { gap: 8px; align-items: center; cursor: pointer; }
  .list { list-style: none; margin: 12px 0 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
  .app { display: flex; flex-direction: column; gap: 6px; padding: 12px 16px; }
  .prog { padding: 0; overflow: hidden; }
  .phead { display: flex; align-items: center; gap: 10px; width: 100%; padding: 12px 16px; background: none; border: 0; color: var(--text); font: inherit; cursor: pointer; text-align: left; }
  .phead:hover { background: var(--surface-2); }
  .phead strong { flex: 1; min-width: 0; }
  .pico { width: 28px; height: 28px; border-radius: 8px; display: grid; place-items: center; background: var(--surface-3); color: var(--text-2); flex: none; }
  .remotes { list-style: none; margin: 0; padding: 0 16px 12px; display: flex; flex-direction: column; gap: 6px; animation: enter 0.2s var(--ease); }
  .remotes li { display: flex; gap: 10px; align-items: center; justify-content: space-between; padding: 8px 10px; border-radius: 9px; background: var(--bg-2); border: 1px solid var(--border); }
  .rmain { display: flex; flex-direction: column; min-width: 0; flex: 1; }
  .tags { gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .ellipsis { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .legend { margin-top: 12px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .dot { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }
  .dot.wifi { background: var(--accent); }
  .dot.mobile { background: var(--warn); }
  @media (max-width: 640px) {
    .summary strong { font-size: 18px; }
    .org { grid-template-columns: minmax(0, 110px) 1fr 32px; }
    .remotes li { flex-direction: column; align-items: stretch; }
    .tags { justify-content: flex-start; }
  }
</style>
