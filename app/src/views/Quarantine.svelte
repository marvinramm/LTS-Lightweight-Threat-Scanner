<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from '../lib/Icon.svelte';
  import { api, type QuarantineItem } from '../lib/api';
  import { refreshOverview, toast } from '../lib/store.svelte';
  import { bytes, dateTime } from '../lib/format';
  import { t } from '../lib/i18n.svelte';

  let items = $state<QuarantineItem[] | null>(null);
  let confirmDelete = $state<string | null>(null);

  async function load() {
    items = await api.listQuarantine();
  }
  onMount(load);

  async function restore(i: QuarantineItem) {
    try {
      const p = await api.restore(i.id);
      toast('warn', t('Restored: {p}', { p }));
    } catch (e) {
      toast('error', String(e));
    }
    await load();
    refreshOverview();
  }

  async function remove(i: QuarantineItem) {
    if (confirmDelete !== i.id) {
      confirmDelete = i.id;
      setTimeout(() => confirmDelete === i.id && (confirmDelete = null), 3000);
      return;
    }
    try {
      await api.deleteQuarantined(i.id);
      toast('ok', t('File permanently deleted.'));
    } catch (e) {
      toast('error', String(e));
    }
    confirmDelete = null;
    await load();
    refreshOverview();
  }
</script>

<header class="head">
  <h1>{t('Quarantine')}</h1>
  <p class="muted">{t('Isolated files are stored defused and cannot be executed.')}</p>
</header>

{#if items && items.length === 0}
  <section class="card empty enter">
    <div class="ico"><Icon name="quarantine" size={32} /></div>
    <h2>{t('Quarantine is empty')}</h2>
    <p class="muted">{t('After a scan you can move detected threats here.')}</p>
  </section>
{:else if items}
  <ul class="list stagger">
    {#each items as i, n (i.id)}
      <li class="card item" style="--i:{n}">
        <span class="chip danger">{i.detection}</span>
        <div class="info">
          <span class="mono selectable" title={i.original_path}>{i.original_path}</span>
          <span class="faint small">{dateTime(i.quarantined_unix)} · {bytes(i.size)} · SHA-256 <span class="selectable">{i.sha256.slice(0, 16)}…</span></span>
        </div>
        <button class="btn sm" onclick={() => restore(i)} title={t('Write the file back to its original location')}><Icon name="restore" size={15} /> {t('Restore')}</button>
        <button class="btn sm danger" onclick={() => remove(i)}>
          <Icon name="trash" size={15} /> {confirmDelete === i.id ? t('Sure?') : t('Delete')}
        </button>
      </li>
    {/each}
  </ul>
{/if}

<style>
  .head { margin-bottom: 22px; }
  .empty { display: flex; flex-direction: column; align-items: center; gap: 10px; padding: 50px; text-align: center; }
  .ico { width: 68px; height: 68px; border-radius: 20px; display: grid; place-items: center; background: var(--ok-soft); color: var(--ok); margin-bottom: 6px; }
  .list { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 10px; }
  .item { display: flex; align-items: center; gap: 14px; padding: 14px 18px; }
  .info { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .info .mono { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  @media (max-width: 640px) {
    .item { flex-wrap: wrap; padding: 14px; }
    .info { flex: 1 1 100%; }
    .item .btn { flex: 1 1 0; }
  }
</style>
