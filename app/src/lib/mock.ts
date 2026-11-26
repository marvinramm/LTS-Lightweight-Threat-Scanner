// Simuliertes Backend für die Browser-Vorschau (`VITE_MOCK=1 npm run dev`).
// Wird im Produktionsbuild nicht mitgeliefert.
import { setBackend, type AuditReport, type Detection, type QuarantineItem, type ScanSummary, type Settings } from './api';

type Cb = (p: unknown) => void;
const listeners = new Map<string, Set<Cb>>();
const emit = (ev: string, p: unknown) => listeners.get(ev)?.forEach((cb) => cb(p));
const now = () => Math.floor(Date.now() / 1000);

let settings: Settings = {
  profile: 'balanced', max_file_size_mb: 512, heuristics: true, excludes: [], abuse_ch_auth_key: null,
  clamav_mirror: null, auto_update: true, animations: true,
};
let audit: AuditReport | null = null;
let lastScan: ScanSummary | null = null;
let scanning = false;
let paused = false;
let cancelled = false;
let quarantine: QuarantineItem[] = [
  { id: 'a1', original_path: 'C:\\Users\\Max\\Downloads\\crack_photoshop_2026.exe', detection: 'Win.Trojan.Agent-1983551', quarantined_unix: now() - 86400 * 3, size: 2_348_112, sha256: '9f2c4e1ab07d3c55e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8' },
];

const detections: Detection[] = [
  { path: 'C:\\Users\\Max\\Downloads\\Rechnung_2026-11.pdf.exe', name: 'Heuristik.Tarnung.DoppelteEndung', kind: 'heuristic', sha256: null, size: 812_032, reason: 'Ausführbare Datei tarnt sich mit doppelter Dateiendung als Dokument' },
  { path: 'C:\\Users\\Max\\AppData\\Local\\Temp\\upd4721\\svchost32.exe', name: 'Malware (MalwareBazaar)', kind: 'signature', sha256: 'c0ffee', size: 1_204_224, reason: null },
];

function auditReport(): AuditReport {
  const f = (id: string, category: string, title: string, status: any, severity: any, detail: string, remediation: string | null = null) => ({ id, category, title, status, severity, detail, remediation });
  const findings = [
    f('sw-winrar', 'Software', 'WinRAR mit aktiv ausgenutzter Pfad-Traversal-Lücke', 'fail', 'high', 'Installiert: WinRAR 7.01 (64-bit) 7.01.0 – sicher ab Version 7.13 (CVE-2025-8088, CVE-2025-6218, CVE-2023-38831)', 'WinRAR auf Version 7.13 oder neuer aktualisieren (win-rar.com). WinRAR hat keine automatische Update-Funktion.'),
    f('smb1', 'Netzwerk', 'Veraltetes SMBv1-Protokoll aktiv', 'fail', 'high', 'SMBv1 Client aktiv – über dieses Protokoll verbreiteten sich WannaCry und NotPetya.', '„Windows-Features aktivieren oder deaktivieren“ → „Unterstützung für SMB 1.0/CIFS-Dateifreigabe“ abwählen.'),
    f('rdp', 'Netzwerk', 'Remotedesktop ist aktiviert', 'warn', 'low', 'RDP mit NLA ist aktiv. Falls nicht benötigt, besser deaktivieren und niemals direkt ins Internet freigeben.', 'Einstellungen → System → Remotedesktop → ausschalten, falls nicht benötigt.'),
    f('cfa', 'Schutz', 'Ransomware-Schutz (Überwachter Ordnerzugriff) aus', 'warn', 'low', 'Programme können ungehindert in Dokumente, Bilder usw. schreiben.', 'Windows-Sicherheit → Viren- & Bedrohungsschutz → Ransomware-Schutz verwalten.'),
    f('lsa-ppl', 'Konten & Anmeldung', 'LSA-Schutz nicht aktiviert', 'warn', 'low', 'Tools wie Mimikatz können mit Adminrechten Anmeldedaten aus LSASS auslesen.', 'Windows-Sicherheit → Gerätesicherheit → Kernisolierung → LSA-Schutz einschalten.'),
    f('ports-summary', 'Netzwerk', 'Offene Netzwerk-Ports', 'info', 'info', '4 TCP-Port(s) auf allen Schnittstellen offen: 135, 445, 3389, 5040'),
    f('defender-rtp', 'Schutz', 'Echtzeitschutz aktiv', 'pass', 'critical', 'Keine Deaktivierung des Defender-Echtzeitschutzes gefunden.'),
    f('os-support', 'System', 'Windows-Version & Sicherheitsupdates', 'pass', 'high', 'Windows 11 25H2 (Build 26200.7462, Professional) wird unterstützt.'),
    f('firewall', 'Netzwerk', 'Firewall für alle Profile aktiv', 'pass', 'high', 'Domänen-, Privat- und Öffentliches Profil sind eingeschaltet.'),
    f('uac', 'Konten & Anmeldung', 'Benutzerkontensteuerung aktiv', 'pass', 'high', 'UAC fragt vor Rechteerhöhungen nach.'),
    f('hosts', 'Netzwerk', 'hosts-Datei unverändert', 'pass', 'high', 'Keine Umleitung wichtiger Domains gefunden.'),
    f('secureboot', 'System', 'Secure Boot aktiv', 'pass', 'medium', 'Der Bootvorgang ist gegen Bootkits geschützt.'),
    f('smartscreen', 'Schutz', 'SmartScreen aktiv', 'pass', 'medium', 'Downloads werden über SmartScreen geprüft.'),
  ];
  return { platform: 'windows x86_64', timestamp_unix: now(), duration_ms: 38, score: 55, findings };
}

function runScan(kind: string) {
  scanning = true; paused = false; cancelled = false;
  const start = Date.now();
  const target = kind === 'quick' ? 9_400 : 412_000;
  const p = { files_discovered: 0, files_scanned: 0, files_from_cache: 0, files_skipped: 0, bytes_read: 0, threats: 0, elapsed_ms: 0, walking_done: false, paused: false, current_path: '' };
  const paths = ['C:\\Users\\Max\\Downloads\\setup_tools_v3.msi', 'C:\\Users\\Max\\AppData\\Local\\Temp\\tmp81F2.tmp', 'C:\\Program Files\\Mozilla Firefox\\xul.dll', 'C:\\Users\\Max\\Desktop\\Projekt\\bericht.docx'];
  let tick = 0;
  const t = setInterval(() => {
    if (paused) { p.paused = true; emit('scan-progress', { ...p }); return; }
    p.paused = false; tick++;
    p.elapsed_ms = Date.now() - start;
    p.files_discovered = Math.min(target, p.files_discovered + 2200);
    p.walking_done = p.files_discovered >= target;
    p.files_scanned = Math.min(p.files_discovered, p.files_scanned + 1300);
    p.files_from_cache = Math.floor(p.files_scanned * 0.62);
    p.bytes_read += 96 * 1024 * 1024;
    p.current_path = paths[tick % paths.length];
    if (tick === 6 || tick === 11) { emit('scan-threat', detections[tick === 6 ? 0 : 1]); p.threats++; }
    emit('scan-progress', { ...p });
    if (cancelled || (p.walking_done && p.files_scanned >= target)) {
      clearInterval(t);
      scanning = false;
      lastScan = { started_unix: Math.floor(start / 1000), duration_ms: p.elapsed_ms, roots: ['C:\\'], profile: settings.profile, threads: 4, files_scanned: p.files_scanned, files_from_cache: p.files_from_cache, files_skipped: 12, bytes_read: p.bytes_read, detections: detections.slice(0, p.threats), cancelled };
      emit('scan-done', lastScan);
    }
  }, 250);
}

export function installMock() {
  setBackend({
    async listen<T>(event: string, cb: (p: T) => void) {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event)!.add(cb as Cb);
      return () => listeners.get(event)!.delete(cb as Cb);
    },
    async invoke<T>(cmd: string, args: Record<string, any> = {}): Promise<T> {
      const r = (v: unknown) => v as T;
      switch (cmd) {
        case 'get_overview':
          return r({ version: '0.1.0', platform: 'windows x86_64', db: { sha256_count: 1_084_211, md5_count: 0, names_count: 1, created_unix: now() - 5400, file_size: 40_640_212 }, last_scan: lastScan, audit_score: audit?.score ?? null, audit_issues: audit ? audit.findings.filter((f) => f.status === 'fail' || f.status === 'warn').length : null, quarantine_count: quarantine.length, scanning, updating: false });
        case 'get_settings': return r(structuredClone(settings));
        case 'save_settings': settings = args.settings; return r(undefined);
        case 'get_last_audit': return r(audit);
        case 'run_audit': audit = auditReport(); return r(audit);
        case 'start_scan': runScan(args.kind); return r(undefined);
        case 'control_scan': if (args.action === 'pause') paused = true; else if (args.action === 'resume') paused = false; else { cancelled = true; paused = false; } return r(undefined);
        case 'get_history': return r(lastScan ? [lastScan] : []);
        case 'list_quarantine': return r(quarantine);
        case 'quarantine_files': return r({ moved: args.items.map((i: any) => ({ id: 'x' + Math.random(), original_path: i.path, detection: i.name, quarantined_unix: now(), size: 1, sha256: '0'.repeat(64) })), failed: [] });
        case 'restore_quarantine': { const it = quarantine.find((q) => q.id === args.id); quarantine = quarantine.filter((q) => q.id !== args.id); return r(it?.original_path); }
        case 'delete_quarantine': quarantine = quarantine.filter((q) => q.id !== args.id); return r(undefined);
        case 'get_paths': return r({ data_dir: 'C:\\Users\\Max\\AppData\\Local\\LTS', feeds_dir: 'C:\\Users\\Max\\AppData\\Local\\LTS\\feeds', quick_scan: [], full_scan: ['C:\\'] });
        case 'update_db':
          setTimeout(() => emit('update-progress', { phase: 'download', source: 'MalwareBazaar (48 h)', bytes: 1_400_000 }), 300);
          setTimeout(() => emit('update-progress', { phase: 'build' }), 1500);
          setTimeout(() => emit('update-done', { info: { sha256_count: 1_084_211, md5_count: 0, names_count: 1, created_unix: now(), file_size: 40_640_212 }, errors: [], sources: [{ source: 'bazaar_full_sha256.zip', sha256: 1_083_520, md5: 0, skipped_lines: 9 }, { source: 'bazaar_recent_sha256.txt', sha256: 691, md5: 0, skipped_lines: 9 }] }), 2600);
          return r(undefined);
      }
      throw new Error('Mock: unbekannter Befehl ' + cmd);
    },
  });
  // Vorschau-Steuerung für Screenshots
  (window as any).__lts = { emit, runScan };
}
