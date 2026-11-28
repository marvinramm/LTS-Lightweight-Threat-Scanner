<script lang="ts">
  // First start: language, abuse.ch key, permissions (Android) and automatic scans.
  import { onMount } from 'svelte';
  import Icon from '../lib/Icon.svelte';
  import logo from '../assets/logo.svg';
  import { api, type AndroidPermissions, type LangPref, type Settings } from '../lib/api';
  import { app, platform, saveSettings, updateDb } from '../lib/store.svelte';
  import { setLangPref, t } from '../lib/i18n.svelte';

  let s = $state<Settings>(structuredClone($state.snapshot(app.settings!)) as Settings);
  let perms = $state<AndroidPermissions | null>(null);
  let saving = $state(false);

  const langs: { id: LangPref; label: string }[] = [
    { id: 'auto', label: 'System default' },
    { id: 'en', label: 'English' },
    { id: 'de', label: 'Deutsch' },
  ];
  const permList: { id: keyof AndroidPermissions; icon: string; title: string; text: string; optional: boolean }[] = [
    { id: 'notifications', icon: 'alert', title: 'Notifications', text: 'So LTS can warn you when a background scan finds something.', optional: false },
    { id: 'battery', icon: 'bolt', title: 'Background scans', text: 'Exempt LTS from battery optimisation so automatic scans run reliably.', optional: false },
    { id: 'localNetwork', icon: 'router', title: 'Devices in your network', text: 'Needed for the network check: lets LTS connect to your router and devices to find open services.', optional: true },
    { id: 'location', icon: 'wifi', title: 'Location (Wi-Fi check)', text: 'Android only shows the Wi-Fi name, its encryption and nearby networks with location access. LTS never stores or sends your location.', optional: true },
    { id: 'allFiles', icon: 'folder', title: 'All files access', text: 'Only needed to also scan the Downloads folder (APK files, documents).', optional: true },
  ];

  async function refreshPerms() {
    perms = await api.androidPermissions().catch(() => null);
  }

  onMount(() => {
    refreshPerms();
    // coming back from an Android settings page → re-check
    const onVisible = () => !document.hidden && refreshPerms();
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  });

  async function grant(id: keyof AndroidPermissions) {
    await api.requestPermission(id);
    // runtime dialogs return quickly – poll a few times
    for (const ms of [800, 2000, 4000]) setTimeout(refreshPerms, ms);
  }

  function setLang(id: LangPref) {
    s.language = id;
    setLangPref(id);
  }

  async function finish() {
    saving = true;
    const key = s.abuse_ch_auth_key?.trim() || null;
    await saveSettings({ ...(s as Settings), abuse_ch_auth_key: key, onboarded: true }, true);
    if (key || (app.overview && app.overview.db.sha256_count === 0)) updateDb();
    saving = false;
  }
</script>

<div class="welcome scroll">
  <div class="inner">
    <header class="hero enter">
      <img src={logo} alt="" width="72" height="72" />
      <h1>{t('Welcome to LTS')}</h1>
      <p class="muted">{t('A few quick steps and LTS is ready. Everything can be changed later in the settings.')}</p>
    </header>

    <section class="card step enter" style="--d:1">
      <div class="num">1</div>
      <div class="body">
        <h2>{t('Language')}</h2>
        <div class="seg">
          {#each langs as l (l.id)}
            <button class:on={s.language === l.id} onclick={() => setLang(l.id)}>{l.id === 'auto' ? t(l.label) : l.label}</button>
          {/each}
        </div>
      </div>
    </section>

    <section class="card step enter" style="--d:2">
      <div class="num">2</div>
      <div class="body">
        <h2>{t('Malware signatures')}</h2>
        <p class="muted small">
          {t('LTS uses MalwareBazaar by abuse.ch – over a million known malware samples. abuse.ch requires a free personal key: sign in at auth.abuse.ch (e.g. with GitHub) and copy your Auth-Key.')}
        </p>
        <input class="input mono" type="password" autocomplete="off" placeholder={t('Paste Auth-Key')}
          value={s.abuse_ch_auth_key ?? ''} oninput={(e) => (s.abuse_ch_auth_key = e.currentTarget.value.trim() || null)} />
        <p class="faint small">{t('Without a key LTS still works with YARA rules, heuristics and the vulnerability check.')}</p>
      </div>
    </section>

    {#if perms}
      <section class="card step enter" style="--d:3">
        <div class="num">3</div>
        <div class="body">
          <h2>{t('Permissions')}</h2>
          <ul class="perms">
            {#each permList as p (p.id)}
              <li>
                <span class="ico" class:ok={perms[p.id]}><Icon name={perms[p.id] ? 'check' : p.icon} size={18} /></span>
                <div class="txt">
                  <strong>{t(p.title)}{#if p.optional} <span class="faint small">({t('optional')})</span>{/if}</strong>
                  <span class="muted small">{t(p.text)}</span>
                </div>
                {#if perms[p.id]}
                  <span class="chip ok">{t('Granted')}</span>
                {:else}
                  <button class="btn sm primary" onclick={() => grant(p.id)}>{t('Grant')}</button>
                {/if}
              </li>
            {/each}
          </ul>
        </div>
      </section>
    {/if}

    <section class="card step enter" style="--d:4">
      <div class="num">{perms ? 4 : 3}</div>
      <div class="body">
        <h2>{t('Automatic scans')}</h2>
        <p class="muted small">
          {platform.android
            ? t('LTS checks your apps in the background with the gentle Eco profile and notifies you about findings.')
            : t('LTS scans in the background with the gentle Eco profile and notifies you about findings.')}
        </p>
        <div class="seg">
          {#each [['off', 'Off'], ['daily', 'Daily'], ['weekly', 'Weekly']] as const as [id, label] (id)}
            <button class:on={s.schedule.interval === id} onclick={() => (s.schedule.interval = id)}>{t(label)}</button>
          {/each}
        </div>
        {#if !platform.android}
          <label class="toggle">
            <span class="switch"><input type="checkbox" bind:checked={s.start_with_system} /><span></span></span>
            <span>{platform.windows ? t('Start with Windows') : t('Start automatically after login')}</span>
          </label>
        {/if}
      </div>
    </section>

    <button class="btn primary lg go" onclick={finish} disabled={saving}>
      {#if saving}<span class="spinner"></span>{:else}<Icon name="check" />{/if} {t('Get started')}
    </button>
  </div>
</div>

<style>
  .welcome { height: 100%; padding: 32px 16px calc(32px + env(safe-area-inset-bottom)); padding-top: calc(32px + env(safe-area-inset-top)); }
  .inner { max-width: 620px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }
  .hero { text-align: center; display: flex; flex-direction: column; align-items: center; gap: 8px; margin-bottom: 10px; }
  .step { display: flex; gap: 14px; animation-delay: calc(var(--d) * 60ms); }
  .num {
    width: 28px; height: 28px; border-radius: 50%; flex: none; display: grid; place-items: center;
    background: var(--accent-soft); color: var(--accent); font-weight: 700; font-size: 13px;
  }
  .body { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 10px; }
  .perms { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
  .perms li { display: flex; align-items: center; gap: 12px; padding: 10px 12px; border-radius: 11px; background: var(--bg-2); border: 1px solid var(--border); }
  .perms .ico { width: 34px; height: 34px; border-radius: 10px; display: grid; place-items: center; flex: none; background: var(--warn-soft); color: var(--warn); }
  .perms .ico.ok { background: var(--ok-soft); color: var(--ok); }
  .txt { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .toggle { display: flex; align-items: center; gap: 12px; cursor: pointer; }
  .go { align-self: stretch; margin-top: 8px; }
</style>
