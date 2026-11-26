// Global app state (Svelte 5 runes). Event listeners are registered exactly once.
import {
  api,
  on,
  type AppUpdate,
  type AppUpdateProgress,
  type AuditReport,
  type Detection,
  type Overview,
  type ScanKind,
  type ScanProgress,
  type ScanSummary,
  type Settings,
  type UpdateDone,
  type UpdateEvent,
} from './api';

export type View = 'dashboard' | 'scan' | 'audit' | 'quarantine' | 'database' | 'settings';

interface Toast {
  id: number;
  kind: 'ok' | 'warn' | 'error' | 'info';
  text: string;
}

export const app = $state({
  view: 'dashboard' as View,
  overview: null as Overview | null,
  settings: null as Settings | null,
  scan: {
    running: false,
    kind: 'quick' as ScanKind,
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
export function toast(kind: Toast['kind'], text: string, ms = 4500) {
  const id = ++toastId;
  app.toasts.push({ id, kind, text });
  setTimeout(() => {
    const i = app.toasts.findIndex((t) => t.id === id);
    if (i >= 0) app.toasts.splice(i, 1);
  }, ms);
}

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
    app.scan.progress = p;
  });
  await on<ScanSummary>('scan-done', (s) => {
    app.scan.running = false;
    app.scan.summary = s;
    const real = s.detections.filter((d) => d.kind === 'signature').length;
    if (s.cancelled) toast('info', 'Scan cancelled.');
    else if (real > 0) toast('error', `${real} threat(s) found!`, 8000);
    else if (s.detections.length > 0) toast('warn', `Scan finished – ${s.detections.length} warning(s).`);
    else toast('ok', 'Scan finished – no threats found.');
    refreshOverview();
  });
  await on<UpdateEvent>('update-progress', (e) => {
    app.update.running = true;
    app.update.phase =
      e.phase === 'download' ? `${e.source}: ${(e.bytes / 1048576).toFixed(1)} MB downloaded` : 'Building database …';
  });
  await on<null>('update-started', () => {
    app.update.running = true;
    app.update.phase = 'Automatic update …';
  });
  await on<UpdateDone>('update-done', (d) => {
    app.update.running = false;
    app.update.phase = '';
    app.update.last = d;
    app.update.error = null;
    if (d.errors.length) toast('warn', `Database updated with warnings: ${d.errors[0]}`, 8000);
    else toast('ok', `Database updated: ${(d.info.sha256_count + d.info.md5_count).toLocaleString()} signatures.`);
    refreshOverview();
  });
  await on<string>('update-error', (e) => {
    app.update.running = false;
    app.update.phase = '';
    app.update.error = e;
    toast('error', `Update failed: ${e}`, 8000);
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
    toast('error', `App update failed: ${e}`, 8000);
  });

  // Pause animations while the window is not visible
  document.addEventListener('visibilitychange', () => {
    document.documentElement.classList.toggle('window-hidden', document.hidden);
  });

  const [settings] = await Promise.all([api.settings(), refreshOverview()]);
  app.settings = settings;
  applyMotion();
  app.audit.report = await api.lastAudit();
  app.appUpdate.available = await api.appUpdate();
}

export async function checkAppUpdate() {
  app.appUpdate.checking = true;
  app.appUpdate.error = null;
  try {
    app.appUpdate.available = await api.checkAppUpdate();
    app.appUpdate.checked = true;
    if (!app.appUpdate.available) toast('ok', 'LTS is up to date.');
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

export function applyMotion() {
  document.documentElement.dataset.motion = app.settings?.animations === false ? 'off' : 'on';
}

export async function startScan(kind: ScanKind, paths?: string[]) {
  try {
    app.scan.kind = kind;
    app.scan.detections = [];
    app.scan.summary = null;
    app.scan.progress = null;
    app.scan.handled = {};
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

export async function updateDb(importPath?: string) {
  try {
    app.update.error = null;
    await api.updateDb(importPath);
    app.update.running = true;
    app.update.phase = importPath ? 'Importing …' : 'Connecting …';
  } catch (e) {
    toast('error', String(e));
  }
}

export async function saveSettings(s: Settings) {
  try {
    await api.saveSettings(s);
    app.settings = s;
    applyMotion();
    toast('ok', 'Settings saved.');
  } catch (e) {
    toast('error', String(e));
  }
}
