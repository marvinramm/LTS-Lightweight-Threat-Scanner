// Globaler App-Zustand (Svelte 5 Runes). Event-Listener werden genau einmal registriert.
import {
  api,
  on,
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

  // Treffer kommen schubweise – gesammelt einmal pro Frame übernehmen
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
    if (s.cancelled) toast('info', 'Scan abgebrochen.');
    else if (real > 0) toast('error', `${real} Bedrohung(en) gefunden!`, 8000);
    else if (s.detections.length > 0) toast('warn', `Scan beendet – ${s.detections.length} Hinweis(e).`);
    else toast('ok', 'Scan beendet – keine Bedrohungen gefunden.');
    refreshOverview();
  });
  await on<UpdateEvent>('update-progress', (e) => {
    app.update.running = true;
    app.update.phase =
      e.phase === 'download' ? `${e.source}: ${(e.bytes / 1048576).toFixed(1)} MB geladen` : 'Datenbank wird gebaut …';
  });
  await on<null>('update-started', () => {
    app.update.running = true;
    app.update.phase = 'Automatische Aktualisierung …';
  });
  await on<UpdateDone>('update-done', (d) => {
    app.update.running = false;
    app.update.phase = '';
    app.update.last = d;
    app.update.error = null;
    if (d.errors.length) toast('warn', `Datenbank aktualisiert, mit Hinweisen: ${d.errors[0]}`, 8000);
    else toast('ok', `Datenbank aktualisiert: ${d.info.sha256_count + d.info.md5_count} Signaturen.`);
    refreshOverview();
  });
  await on<string>('update-error', (e) => {
    app.update.running = false;
    app.update.phase = '';
    app.update.error = e;
    toast('error', `Aktualisierung fehlgeschlagen: ${e}`, 8000);
  });

  // Animationen pausieren, wenn das Fenster nicht sichtbar ist
  document.addEventListener('visibilitychange', () => {
    document.documentElement.classList.toggle('window-hidden', document.hidden);
  });

  const [settings] = await Promise.all([api.settings(), refreshOverview()]);
  app.settings = settings;
  applyMotion();
  app.audit.report = await api.lastAudit();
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
    // Kurze Mindestdauer, damit die Animation nicht nur aufblitzt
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
    app.update.phase = importPath ? 'Importiere …' : 'Verbinde …';
  } catch (e) {
    toast('error', String(e));
  }
}

export async function saveSettings(s: Settings) {
  try {
    await api.saveSettings(s);
    app.settings = s;
    applyMotion();
    toast('ok', 'Einstellungen gespeichert.');
  } catch (e) {
    toast('error', String(e));
  }
}
