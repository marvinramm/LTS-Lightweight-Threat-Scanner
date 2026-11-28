<script lang="ts">
  // Network check: Wi-Fi security, nearby networks, devices in the LAN and their services.
  import Icon from '../lib/Icon.svelte';
  import ScoreRing from '../components/ScoreRing.svelte';
  import Radar from '../components/Radar.svelte';
  import FindingList from '../components/FindingList.svelte';
  import NetMap from '../components/NetMap.svelte';
  import Traffic from '../components/Traffic.svelte';
  import { deviceKind, RISKY } from '../lib/devices';
  import { app, platform, runNetscan } from '../lib/store.svelte';
  import { dateTime, duration, num } from '../lib/format';
  import { t } from '../lib/i18n.svelte';
  import { api, type NetDevice, type WifiNetwork, type WifiSecurity } from '../lib/api';

  let mode = $state<'check' | 'traffic'>('check');
  let tab = $state<'findings' | 'map' | 'devices' | 'nearby'>('findings');
  let selected = $state<string | null>(null);
  const selDevice = $derived(app.net.report?.devices.find((d) => d.ip === selected) ?? null);
  let filter = $state<'issues' | 'all'>('issues');

  const r = $derived(app.net.report);
  const p = $derived(app.net.progress);
  const issues = $derived(r?.findings.filter((f) => f.status === 'fail' || f.status === 'warn') ?? []);
  const shown = $derived(filter === 'all' ? (r?.findings ?? []) : issues);
  const nearby = $derived(
    [...(r?.wifi.nearby ?? [])].filter((n) => n.ssid).sort((a, b) => (b.signal ?? 0) - (a.signal ?? 0)),
  );

  const phases: Record<string, string> = {
    discover: 'Looking for devices …',
    services: 'Checking services …',
    names: 'Resolving names …',
  };
  const pct = $derived(p && p.total ? p.done / p.total : 0);

  const secLabel: Record<WifiSecurity, string> = {
    open: 'Open', wep: 'WEP', wpa: 'WPA', wpa2: 'WPA2', wpa3: 'WPA3', owe: 'OWE', enterprise: 'Enterprise', unknown: '?',
  };
  const secClass = (s: WifiSecurity) =>
    s === 'open' || s === 'wep' ? 'danger' : s === 'wpa' ? 'warn' : s === 'unknown' ? 'neutral' : 'ok';
  const secText = (s: WifiSecurity) => (s === 'open' ? t('Open') : secLabel[s]);

  const deviceIcon = (d: NetDevice) => deviceKind(d).icon;
  const deviceName = (d: NetDevice) =>
    d.hostname ?? (d.is_gateway ? t('Router') : d.is_self ? t('This device') : t('Unknown device'));

  const isCurrent = (n: WifiNetwork) => {
    const c = r?.wifi.connected;
    if (!c) return false;
    return n.bssid && c.bssid ? n.bssid === c.bssid : n.ssid === c.ssid;
  };
  const bars = (n: WifiNetwork) => Math.max(1, Math.ceil((n.signal ?? 0) / 25));

  async function grantLocation() {
    const perms = await api.androidPermissions().catch(() => null);
    await api.requestPermission(perms && !perms.location ? 'location' : 'locationSettings');
  }
</script>

<header class="row between head">
  <div>
    <h1>{t('Network')}</h1>
    <p class="muted">{t('Wi-Fi security, devices in your network and their open services')}</p>
  </div>
  {#if mode === 'traffic'}
    <span></span>
  {:else if app.net.running}
    <button class="btn" onclick={() => api.cancelNetscan()}><Icon name="stop" /> {t('Cancel')}</button>
  {:else}
    <button class="btn primary" onclick={runNetscan}>
      <Icon name="refresh" /> {r ? t('Check again') : t('Check now')}
    </button>
  {/if}
</header>

<div class="seg modes">
  <button class:on={mode === 'check'} onclick={() => (mode = 'check')}><Icon name="wifi" size={15} /> {t('Network check')}</button>
  <button class:on={mode === 'traffic'} onclick={() => (mode = 'traffic')}><Icon name="arrows" size={15} /> {t('Where does my data go?')}</button>
</div>

{#if mode === 'traffic'}
  <Traffic />
{:else}
{#if app.net.running}
  <section class="card running enter">
    <Radar active={true} tone="accent" blips={p?.devices ?? 0}>
      <strong class="big">{p?.devices ?? 0}</strong>
      <span class="faint small">{t('devices')}</span>
    </Radar>
    <div class="prog">
      <h2>{t(phases[p?.phase ?? 'discover'])}</h2>
      <div class="bar" class:indeterminate={!p}><i style:transform={p ? `scaleX(${pct})` : undefined}></i></div>
      <p class="faint small">
        {#if p}{num(p.done)} / {num(p.total)}{:else}{t('Reading Wi-Fi details …')}{/if}
      </p>
      <p class="faint small">{t('Only your own network is checked, with short connection attempts – nothing is changed.')}</p>
    </div>
  </section>
{:else if !r}
  <section class="card empty enter">
    <div class="empty-ico"><Icon name="wifi" size={34} /></div>
    <h2>{t('Network not checked yet')}</h2>
    <p class="muted">
      {t('LTS checks the Wi-Fi encryption, looks for fake twins of your network, lists all devices with their open services and checks the router for Telnet, UPnP and ARP spoofing. Takes about 10–30 seconds.')}
    </p>
    <p class="faint small">{t('Only check networks you own or are allowed to test.')}</p>
    <button class="btn primary lg" onclick={runNetscan}><Icon name="play" /> {t('Start check')}</button>
  </section>
{/if}

{#if r && !app.net.running}
  <section class="card summary enter">
    <ScoreRing score={r.score} size={140} />
    <div class="tiles">
      <div class="tile">
        <span class="label"><Icon name="wifi" size={15} /> {t('Wi-Fi')}</span>
        {#if r.wifi.connected}
          {@const c = r.wifi.connected}
          <strong class="ellipsis" title={c.ssid}>{c.ssid || t('Hidden network')}</strong>
          <span class="row gap">
            <span class="chip {secClass(c.security)}"><Icon name="lock" size={12} /> {secText(c.security)}</span>
            {#if c.signal != null}
              <span class="signal" title="{c.signal} %">
                {#each [1, 2, 3, 4] as b (b)}<i class:on={b <= bars(c)}></i>{/each}
              </span>
            {/if}
            {#if c.channel}<span class="faint small">{t('Channel {n}', { n: c.channel })}</span>{/if}
          </span>
        {:else}
          <strong>{r.lan?.wireless === false ? t('Cable / mobile data') : t('No details')}</strong>
        {/if}
      </div>
      <div class="tile">
        <span class="label"><Icon name="router" size={15} /> {t('Network')}</span>
        {#if r.lan}
          <strong class="mono">{r.lan.ip}/{r.lan.prefix}</strong>
          <span class="faint small mono ellipsis">{t('Router')} {r.lan.gateway ?? '–'} · DNS {r.lan.dns.slice(0, 2).join(', ') || '–'}</span>
        {:else}
          <strong>{t('Not connected')}</strong>
        {/if}
      </div>
      <div class="tile">
        <span class="label"><Icon name="dashboard" size={15} /> {t('Devices')}</span>
        <strong>{r.devices.filter((d) => !d.is_self).length}</strong>
        <span class="faint small">{t('{n} addresses checked · {d}', { n: r.hosts_probed, d: duration(r.duration_ms) })}</span>
      </div>
    </div>
    <p class="faint small meta">{dateTime(r.timestamp_unix)}</p>
  </section>

  {#if r.lan?.blocked}
    <div class="note warn enter">
      <Icon name="alert" size={18} />
      <span>{t('Android blocks access to devices in your network. Allow it, then check again.')}</span>
      <button class="btn sm" onclick={() => api.requestPermission('localNetwork')}>{t('Allow')}</button>
    </div>
  {/if}

  {#if r.wifi.note}
    <div class="note enter">
      <Icon name="info" size={18} />
      <span>{r.wifi.note}</span>
      {#if platform.android}
        <button class="btn sm" onclick={grantLocation}>{t('Allow')}</button>
      {/if}
    </div>
  {/if}

  <div class="row between toolbar">
    <div class="seg">
      <button class:on={tab === 'findings'} onclick={() => (tab = 'findings')}>{t('Findings ({n})', { n: issues.length })}</button>
      <button class:on={tab === 'map'} onclick={() => (tab = 'map')}>{t('Map')}</button>
      <button class:on={tab === 'devices'} onclick={() => (tab = 'devices')}>{t('Devices ({n})', { n: r.devices.length })}</button>
      <button class:on={tab === 'nearby'} onclick={() => (tab = 'nearby')}>{t('Wi-Fi nearby ({n})', { n: nearby.length })}</button>
    </div>
    {#if tab === 'findings'}
      <label class="row small faint all">
        <input type="checkbox" checked={filter === 'all'} onchange={(e) => (filter = e.currentTarget.checked ? 'all' : 'issues')} />
        {t('Show passed checks')}
      </label>
    {/if}
  </div>

  {#key tab + r.timestamp_unix}
    {#if tab === 'findings'}
      <FindingList findings={shown} />
    {:else if tab === 'map'}
      <section class="card mapcard">
        <NetMap devices={r.devices} bind:selected />
        <p class="faint small center">{t('Tap a device for details. Orange = risky services open.')}</p>
      </section>
      {#if selDevice}
        {@const d = selDevice}
        <div class="card device sel enter" class:gw={d.is_gateway} class:self={d.is_self}>
          <span class="dico"><Icon name={deviceIcon(d)} size={18} /></span>
          <div class="dmain">
            <div class="row gap wrap">
              <strong class="ellipsis">{deviceName(d)}</strong>
              <span class="chip neutral">{deviceKind(d).label}</span>
            </div>
            <span class="faint small mono">{d.ip}{#if d.mac} · {d.mac}{/if}</span>
            {#if d.upnp}<span class="faint small ellipsis" title={d.upnp}>UPnP: {d.upnp.replace(/^IGD\s*/, '')}</span>{/if}
            {#if d.services.length}
              <span class="row gap wrap svc">
                {#each d.services as s (s.port)}
                  <span class="chip {RISKY.has(s.port) ? 'warn' : 'neutral'}" title="Port {s.port}">{s.name} <span class="faint">{s.port}</span></span>
                {/each}
              </span>
            {:else if !d.is_self}
              <span class="faint small">{t('No open services found')}</span>
            {/if}
          </div>
        </div>
      {/if}
    {:else if tab === 'devices'}
      <ul class="devices stagger">
        {#each r.devices as d, i (d.ip)}
          <li class="card device" class:gw={d.is_gateway} class:self={d.is_self} style="--i:{i}">
            <span class="dico"><Icon name={deviceIcon(d)} size={18} /></span>
            <div class="dmain">
              <div class="row gap wrap">
                <strong class="ellipsis">{deviceName(d)}</strong>
                {#if d.is_gateway}<span class="chip neutral">{t('Router')}</span>{/if}
                {#if d.is_self}<span class="chip ok">{t('This device')}</span>{/if}
              </div>
              <span class="faint small mono">{d.ip}{#if d.mac} · {d.mac}{/if}</span>
              {#if d.upnp}<span class="faint small ellipsis" title={d.upnp}>UPnP: {d.upnp.replace(/^IGD\s*/, '')}</span>{/if}
              {#if d.services.length}
                <span class="row gap wrap svc">
                  {#each d.services as s (s.port)}
                    <span class="chip {RISKY.has(s.port) ? 'warn' : 'neutral'}" title="Port {s.port}">{s.name} <span class="faint">{s.port}</span></span>
                  {/each}
                </span>
              {:else if !d.is_self}
                <span class="faint small">{t('No open services found')}</span>
              {/if}
            </div>
          </li>
        {/each}
      </ul>
    {:else}
      <ul class="nets stagger">
        {#each nearby as n, i (n.ssid + (n.bssid ?? i))}
          <li class="card net" class:cur={isCurrent(n)} style="--i:{i}">
            <span class="signal" title="{n.signal ?? '?'} %">
              {#each [1, 2, 3, 4] as b (b)}<i class:on={b <= bars(n)}></i>{/each}
            </span>
            <div class="dmain">
              <strong class="ellipsis">{n.ssid}</strong>
              <span class="faint small mono">{n.bssid ?? ''}{#if n.channel}{n.bssid ? ' · ' : ''}{t('Channel {n}', { n: n.channel })}{/if}</span>
            </div>
            <span class="chip {secClass(n.security)}">{secText(n.security)}</span>
          </li>
        {:else}
          <li class="card none faint">{r.wifi.note ?? t('No networks found')}</li>
        {/each}
      </ul>
    {/if}
  {/key}
{/if}
{/if}

<style>
  .head { margin-bottom: 16px; }
  .modes { margin-bottom: 18px; }
  .modes button { display: inline-flex; align-items: center; gap: 6px; }
  .mapcard { padding: 12px; }
  .center { text-align: center; }
  .device.sel { margin-top: 10px; }
  .empty { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 12px; padding: 50px; }
  .empty p { max-width: 620px; }
  .empty-ico { width: 72px; height: 72px; border-radius: 22px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); margin-bottom: 6px; }

  .running { display: flex; align-items: center; gap: 36px; flex-wrap: wrap; }
  .running :global(.radar) { width: 180px; height: 180px; flex: none; }
  .big { font-size: 34px; line-height: 1; }
  .prog { flex: 1; min-width: 220px; display: flex; flex-direction: column; gap: 10px; }

  .summary { display: flex; align-items: center; gap: 32px; flex-wrap: wrap; position: relative; }
  .tiles { flex: 1; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; min-width: 0; }
  .tile { display: flex; flex-direction: column; gap: 6px; padding: 14px 16px; border-radius: 12px; background: var(--bg-2); border: 1px solid var(--border); min-width: 0; }
  .tile .label { display: flex; align-items: center; gap: 6px; color: var(--text-3); font-size: 12px; font-weight: 600; }
  .tile strong { font-size: 17px; }
  .meta { position: absolute; right: 20px; top: 14px; }
  .ellipsis { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .gap { gap: 8px; align-items: center; }
  .wrap { flex-wrap: wrap; }

  .signal { display: inline-flex; align-items: flex-end; gap: 2px; height: 14px; flex: none; }
  .signal i { width: 4px; border-radius: 1px; background: var(--surface-3); }
  .signal i:nth-child(1) { height: 25%; }
  .signal i:nth-child(2) { height: 50%; }
  .signal i:nth-child(3) { height: 75%; }
  .signal i:nth-child(4) { height: 100%; }
  .signal i.on { background: var(--accent); }

  .note {
    display: flex; align-items: center; gap: 12px; margin-top: 16px; padding: 12px 14px; border-radius: 12px;
    background: var(--info-soft); color: var(--info); border: 1px solid rgba(110, 168, 255, 0.3);
  }
  .note span { flex: 1; color: var(--text); }
  .note.warn { background: var(--warn-soft); color: var(--warn); border-color: rgba(255, 190, 80, 0.35); }

  .toolbar { margin: 20px 0 12px; gap: 12px; flex-wrap: wrap; }
  .all { gap: 8px; align-items: center; cursor: pointer; }

  .devices, .nets { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 10px; }
  .device, .net { display: flex; gap: 12px; align-items: flex-start; padding: 14px 16px; min-width: 0; }
  .net { align-items: center; }
  .dico { width: 36px; height: 36px; border-radius: 10px; display: grid; place-items: center; flex: none; background: var(--surface-3); color: var(--text-2); }
  .gw .dico { background: var(--accent-soft); color: var(--accent); }
  .self .dico { background: var(--ok-soft); color: var(--ok); }
  .dmain { display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0; }
  .svc { margin-top: 4px; gap: 6px; }
  .net.cur { border-color: rgba(52, 245, 200, 0.4); }
  .none { grid-column: 1 / -1; }

  @media (max-width: 900px) {
    .tiles { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 640px) {
    .head { flex-wrap: wrap; gap: 12px; }
    .running { flex-direction: column; gap: 18px; }
    .running .prog { width: 100%; min-width: 0; }
    .summary { flex-direction: column; align-items: stretch; gap: 16px; }
    .summary :global(.ring) { align-self: center; }
    .meta { position: static; text-align: center; }
    .toolbar .seg { width: 100%; }
    .devices, .nets { grid-template-columns: minmax(0, 1fr); }
    .empty { padding: 32px 18px; }
  }
</style>
