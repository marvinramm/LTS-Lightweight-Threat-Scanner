// Global app state (Svelte 5 runes). Event listeners are registered exactly once.
import {
  api,
  on,
  type AppUpdate,
  type AppUpdateProgress,
  type AuditReport,
  type NetProgress,
  type NetReport,
  type Detection,
  type Overview,
  type ScanKind,
  type ScanProgress,
  type ScanSummary,
  type Settings,
  type UpdateDone,
  type UpdateEvent,
} from './api';
import { setLangPref, t } from './i18n.svelte';

export type View = 'dashboard' | 'scan' | 'audit' | 'network' | 'quarantine' | 'database' | 'settings';

interface Toast {
  id: number;
  kind: 'ok' | 'warn' | 'error' | 'info';
  text: string;
  /** optional view to open when the toast is tapped */
  view?: View;
}

export const app = $state({
  view: 'dashboard' as View,
  overview: null as Overview | null,
  settings: null as Settings | null,
  scan: {
    running: false,
    kind: 'quick' as ScanKind,
    scheduled: false,
    progress: null as ScanProgress | null,
    detections: [] as Detection[],
    summary: null as ScanSummary | null,
    handled: {} as Record<string, 'quarantined' | 'ignored'>,
  },
  update: {
    running: false,
    phase: '' as string,
    last: null as UpdateDone | null,
    error: null as string | null,
  },
  audit: {
    running: false,
    report: null as AuditReport | null,
  },
  net: {
    running: false,
    progress: null as NetProgress | null,
    report: null as NetReport | null,
  },
  appUpdate: {
    available: null as AppUpdate | null,
    checking: false,
    installing: false,
    progress: null as AppUpdateProgress | null,
    checked: false,
    error: null as string | null,
  },
  toasts: [] as Toast[],
});

let toastId = 0;
export function toast(kind: Toast['kind'], text: string, ms = 4500, view?: View) {
  const id = ++toastId;
  // at most two at a time – the newest replaces the oldest
  if (app.toasts.length >= 2) app.toasts.splice(0, app.toasts.length - 1);
  app.toasts.push({ id, kind, text, view });
  setTimeout(() => {
    const i = app.toasts.findIndex((x) => x.id === id);
    if (i >= 0) app.toasts.splice(i, 1);
  }, ms);
}

export function dismissToast(id: number, view?: View) {
  const i = app.toasts.findIndex((x) => x.id === id);
  if (i >= 0) app.toasts.splice(i, 1);
  if (view) app.view = view;
}

/** Platform helpers (the backend reports e.g. "windows x86_64", "linux x86_64", "android aarch64"). */
export const platform = {
  get windows() {
    return app.overview?.platform.startsWith('windows') ?? true;
  },
  get android() {
    return app.overview?.platform.startsWith('android') ?? false;
  },
};

export function go(view: View) {
  app.view = view;
}

export async function refreshOverview() {
  try {
    app.overview = await api.overview();
    app.scan.running = app.overview.scanning || app.scan.running;
    app.update.running = app.overview.updating || app.update.running;
  } catch (e) {
    toast('error', String(e));
  }
}

let initialized = false;

export async function init() {
  if (initialized) return;
  initialized = true;

  // Detections arrive in bursts – apply them in one batch per frame
  let pending: Detection[] = [];
  let flush = 0;
  await on<Detection>('scan-threat', (d) => {
    pending.push(d);
    if (!flush) {
      flush = requestAnimationFrame(() => {
        app.scan.detections.push(...pending);
        pending = [];
        flush = 0;
      });
    }
  });
  await on<ScanProgress>('scan-progress', (p) => {
    app.scan.running = true;
    app.scan.progress = p;
  });
  await on<NetProgress>('netscan-progress', (p) => {
    if (app.net.running) app.net.progress = p;
  });
  await on<ScanKind>('scan-started', (kind) => {
    // scheduled scan started in the background
    resetScan(kind);
    app.scan.running = true;
    app.scan.scheduled = true;
    toast('info', t('Scheduled scan started.'));
  });
  await on<ScanSummary>('scan-done', (s) => {
    app.scan.running = false;
    app.scan.summary = s;
    const real = s.detections.filter((d) => d.kind === 'signature' || d.kind === 'rule').length;
    if (s.cancelled) toast('info', t('Scan cancelled.'));
    else if (real > 0) toast('error', t('{n} threat(s) found!', { n: real }), 8000);
    else if (s.detections.length > 0) toast('warn', t('Scan finished – {n} warning(s).', { n: s.detections.length }));
    else toast('ok', t('Scan finished – no threats found.'));
    refreshOverview();
  });
  await on<UpdateEvent>('update-progress', (e) => {
    app.update.running = true;
    app.update.phase =
      e.phase === 'download'
        ? t('{src}: {mb} MB downloaded', { src: e.source, mb: (e.bytes / 1048576).toFixed(1) })
        : t('Building database …');
  });
  await on<null>('update-started', () => {
    app.update.running = true;
    app.update.phase = t('Automatic update …');
  });
  await on<UpdateDone>('update-done', (d) => {
    app.update.running = false;
    app.update.phase = '';
    app.update.last = d;
    app.update.error = null;
    // details are listed on the database page – the toast stays short
    if (d.errors.length) toast('warn', t('Database updated – {n} note(s), tap for details', { n: d.errors.length }), 6000, 'database');
    else toast('ok', t('Database updated: {n} signatures.', { n: (d.info.sha256_count + d.info.md5_count).toLocaleString() }));
    refreshOverview();
  });
  await on<string>('update-error', (e) => {
    app.update.running = false;
    app.update.phase = '';
    app.update.error = e;
    toast('error', t('Update failed: {e}', { e }), 8000);
  });
  await on<AppUpdate>('app-update-available', (u) => {
    app.appUpdate.available = u;
  });
  await on<string>('app-update-installing', () => {
    app.appUpdate.installing = true;
    app.appUpdate.error = null;
  });
  await on<AppUpdateProgress>('app-update-progress', (p) => {
    app.appUpdate.progress = p;
  });
  await on<string>('app-update-error', (e) => {
    app.appUpdate.installing = false;
    app.appUpdate.error = e;
    toast('error', t('App update failed: {e}', { e }), 8000);
  });

  // Pause animations while the window is not visible
  document.addEventListener('visibilitychange', () => {
    document.documentElement.classList.toggle('window-hidden', document.hidden);
  });

  const [settings] = await Promise.all([api.settings(), refreshOverview()]);
  app.settings = settings;
  applyPrefs();
  app.audit.report = await api.lastAudit();
  app.net.report = await api.lastNetscan().catch(() => null);
  app.appUpdate.available = await api.appUpdate();

  // The window may have been (re)opened from the tray while a scan is running
  const current = await api.currentScan();
  if (current) {
    app.scan.running = true;
    app.scan.kind = current.kind;
    app.scan.scheduled = current.scheduled;
    app.scan.progress = current.progress;
    app.scan.detections = current.detections;
    app.view = 'scan';
  }
}

export function applyPrefs() {
  document.documentElement.dataset.motion = app.settings?.animations === false ? 'off' : 'on';
  setLangPref(app.settings?.language);
}

function resetScan(kind: ScanKind) {
  app.scan.kind = kind;
  app.scan.scheduled = false;
  app.scan.detections = [];
  app.scan.summary = null;
  app.scan.progress = null;
  app.scan.handled = {};
}

export async function startScan(kind: ScanKind, paths?: string[]) {
  try {
    resetScan(kind);
    await api.startScan(kind, paths, app.settings?.profile);
    app.scan.running = true;
    app.view = 'scan';
  } catch (e) {
    toast('error', String(e));
  }
}

export async function runAudit() {
  if (app.audit.running) return;
  app.audit.running = true;
  try {
    // Short minimum duration so the animation doesn't just flash
    const [report] = await Promise.all([api.runAudit(), new Promise((r) => setTimeout(r, 600))]);
    app.audit.report = report as AuditReport;
    refreshOverview();
  } catch (e) {
    toast('error', String(e));
  } finally {
    app.audit.running = false;
  }
}

export async function runNetscan() {
  if (app.net.running) return;
  app.net.running = true;
  app.net.progress = null;
  try {
    app.net.report = await api.runNetscan();
  } catch (e) {
    toast('error', String(e));
  } finally {
    app.net.running = false;
  }
}

export async function updateDb(importPath?: string) {
  try {
    app.update.error = null;
    await api.updateDb(importPath);
    app.update.running = true;
    app.update.phase = importPath ? t('Importing …') : t('Connecting …');
  } catch (e) {
    toast('error', String(e));
  }
}

export async function saveSettings(s: Settings, quiet = false) {
  try {
    const languageChanged = s.language !== app.settings?.language;
    await api.saveSettings(s);
    app.settings = s;
    applyPrefs();
    if (!quiet) toast('ok', t('Settings saved.'));
    // audit texts come from the backend in the chosen language
    if (languageChanged && app.audit.report) runAudit();
  } catch (e) {
    toast('error', String(e));
  }
}

export async function checkAppUpdate() {
  app.appUpdate.checking = true;
  app.appUpdate.error = null;
  try {
    app.appUpdate.available = await api.checkAppUpdate();
    app.appUpdate.checked = true;
    if (!app.appUpdate.available) toast('ok', t('LTS is up to date.'));
  } catch (e) {
    app.appUpdate.error = String(e);
  } finally {
    app.appUpdate.checking = false;
  }
}

export async function installAppUpdate() {
  try {
    app.appUpdate.installing = true;
    await api.installAppUpdate();
  } catch (e) {
    app.appUpdate.installing = false;
    toast('error', String(e), 8000);
  }
}
