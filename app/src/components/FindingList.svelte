<script lang="ts">
  // Expandable list of audit/network findings.
  import Icon from '../lib/Icon.svelte';
  import { severityLabel } from '../lib/format';
  import { t } from '../lib/i18n.svelte';
  import type { Finding } from '../lib/api';

  let { findings }: { findings: Finding[] } = $props();
  const statusIcon: Record<Finding['status'], string> = { pass: 'check', fail: 'x', warn: 'alert', info: 'info' };
</script>

<ul class="findings stagger">
  {#each findings as f, i (f.id)}
    <li class="card finding {f.status}" style="--i:{i}">
      <details open={f.status === 'fail'}>
        <summary>
          <span class="st"><Icon name={statusIcon[f.status]} size={16} stroke={2.6} /></span>
          <span class="ttl">{f.title}</span>
          <span class="chip neutral">{f.category}</span>
          {#if f.status !== 'pass' && f.status !== 'info'}<span class="chip {f.severity}">{severityLabel(f.severity)}</span>{/if}
        </summary>
        <div class="body">
          <p class="muted selectable pre">{f.detail}</p>
          {#if f.remediation && f.status !== 'pass'}
            <p class="fix selectable"><strong>{t('Fix:')}</strong> {f.remediation}</p>
          {/if}
        </div>
      </details>
    </li>
  {:else}
    <li class="card none"><Icon name="check" /> {t('Nothing to do – all good.')}</li>
  {/each}
</ul>

<style>
  .findings { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 10px; }
  .finding { padding: 0; overflow: hidden; border-left: 3px solid var(--border-strong); }
  .finding.fail { border-left-color: var(--danger); }
  .finding.warn { border-left-color: var(--warn); }
  .finding.pass { border-left-color: var(--ok); }
  .finding.info { border-left-color: var(--info); }
  summary { display: flex; align-items: center; gap: 12px; padding: 14px 18px; cursor: pointer; list-style: none; }
  summary::-webkit-details-marker { display: none; }
  summary:hover { background: var(--surface-2); }
  .st { width: 26px; height: 26px; border-radius: 8px; display: grid; place-items: center; flex: none; }
  .fail .st { background: var(--danger-soft); color: var(--danger); }
  .warn .st { background: var(--warn-soft); color: var(--warn); }
  .pass .st { background: var(--ok-soft); color: var(--ok); }
  .info .st { background: var(--info-soft); color: var(--info); }
  .ttl { flex: 1; font-weight: 600; min-width: 0; overflow-wrap: anywhere; }
  .body { padding: 0 18px 16px 56px; display: flex; flex-direction: column; gap: 8px; animation: enter 0.25s var(--ease); }
  .pre { white-space: pre-line; word-break: break-word; }
  .fix { background: var(--bg-2); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px; color: var(--text-2); }
  .fix strong { color: var(--accent); }
  .none { display: flex; gap: 10px; align-items: center; color: var(--ok); }

  @media (max-width: 640px) {
    summary { flex-wrap: wrap; padding: 12px 14px; gap: 8px 10px; }
    .ttl { flex: 1 1 calc(100% - 40px); }
    .body { padding: 0 14px 14px; }
  }
</style>
