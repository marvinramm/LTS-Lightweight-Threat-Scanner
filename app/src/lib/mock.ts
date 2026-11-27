// Simulated backend for the browser preview (`VITE_MOCK=1 npm run dev`).
// Not included in production builds.
import { setBackend, type AuditReport, type Detection, type QuarantineItem, type ScanSummary, type Settings } from './api';

type Cb = (p: unknown) => void;
const listeners = new Map<string, Set<Cb>>();
const emit = (ev: string, p: unknown) => listeners.get(ev)?.forEach((cb) => cb(p));
const now = () => Math.floor(Date.now() / 1000);

let settings: Settings = {
  profile: 'balanced', max_file_size_mb: 512, heuristics: true, excludes: [], abuse_ch_auth_key: null,
  clamav_mirror: null, auto_update: true, animations: true, auto_install_updates: true, language: 'auto',
  scan_archives: true, scan_processes: true, scan_autostart: true, start_with_system: true, close_to_tray: true,
  notifications: true, schedule: { interval: 'weekly', kind: 'quick', hour: 12 }, yara: true, clamav_pattern_limit: 10000, onboarded: import.meta.env.VITE_MOCK_WELCOME !== '1',
};
let audit: AuditReport | null = null;
const mockPerms = { notifications: false, battery: false, allFiles: false };
let lastScan: ScanSummary | null = null;
let scanning = false;
let paused = false;
let cancelled = false;
let quarantine: QuarantineItem[] = [
  { id: 'a1', original_path: 'C:\\Users\\Max\\Downloads\\crack_photoshop_2026.exe', detection: 'Win.Trojan.Agent-1983551', quarantined_unix: now() - 86400 * 3, size: 2_348_112, sha256: '9f2c4e1ab07d3c55e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8' },
];

const detections: Detection[] = [
  { path: 'C:\\Users\\Max\\Downloads\\Invoice_2026-11.pdf.exe', name: 'Heuristic.Masquerade.DoubleExtension', kind: 'heuristic', sha256: null, size: 812_032, reason: 'Executable disguised as a document using a double file extension', archive_entry: null },
  { path: 'C:\\Users\\Max\\Downloads\\Lieferschein.zip', name: 'AgentTesla (MalwareBazaar)', kind: 'signature', sha256: 'c0ffee', size: 1_204_224, reason: null, archive_entry: 'Lieferschein_0412.exe' },
];

function auditReport(): AuditReport {
  const f = (id: string, category: string, title: string, status: any, severity: any, detail: string, remediation: string | null = null) => ({ id, category, title, status, severity, detail, remediation });
  const findings = [
    f('sw-winrar', 'Software', 'WinRAR with an actively exploited path traversal vulnerability', 'fail', 'high', 'Installed: WinRAR 7.01 (64-bit) 7.01.0 – fixed in version 7.13 (CVE-2025-8088, CVE-2025-6218, CVE-2023-38831)', 'Update WinRAR to 7.13 or newer (win-rar.com). WinRAR has no automatic updater.'),
    f('smb1', 'Network', 'Legacy SMBv1 protocol active', 'fail', 'high', 'SMBv1 client enabled – WannaCry and NotPetya spread through this protocol.', '"Turn Windows features on or off" → untick "SMB 1.0/CIFS File Sharing Support".'),
    f('rdp', 'Network', 'Remote Desktop is enabled', 'warn', 'low', 'RDP with NLA is enabled. Turn it off if not needed and never expose it directly to the internet.', 'Settings → System → Remote Desktop → turn off if not needed.'),
    f('cfa', 'Protection', 'Ransomware protection (controlled folder access) off', 'warn', 'low', 'Programs can write to Documents, Pictures etc. without restriction.', 'Windows Security → Virus & threat protection → Manage ransomware protection.'),
    f('lsa-ppl', 'Accounts & sign-in', 'LSA protection not enabled', 'warn', 'low', 'With admin rights, tools such as Mimikatz can dump credentials from LSASS.', 'Windows Security → Device security → Core isolation → turn on LSA protection.'),
    f('ports-summary', 'Network', 'Open network ports', 'info', 'info', '4 TCP port(s) open on all interfaces: 135, 445, 3389, 5040'),
    f('defender-rtp', 'Protection', 'Real-time protection active', 'pass', 'critical', 'No deactivation of Defender real-time protection found.'),
    f('os-support', 'System', 'Windows version & security updates', 'pass', 'high', 'Windows 11 25H2 (build 26200.7462, Professional) is supported.'),
    f('firewall', 'Network', 'Firewall active for all profiles', 'pass', 'high', 'Domain, private and public profiles are enabled.'),
    f('uac', 'Accounts & sign-in', 'User Account Control active', 'pass', 'high', 'UAC asks before elevating rights.'),
    f('hosts', 'Network', 'Hosts file unmodified', 'pass', 'high', 'No redirection of important domains found.'),
    f('secureboot', 'System', 'Secure Boot active', 'pass', 'medium', 'The boot process is protected against bootkits.'),
    f('smartscreen', 'Protection', 'SmartScreen active', 'pass', 'medium', 'Downloads are checked by SmartScreen.'),
  ];
  return { platform: 'windows x86_64', timestamp_unix: now(), duration_ms: 38, score: 55, findings };
}

function runScan(kind: string) {
  scanning = true; paused = false; cancelled = false;
  const start = Date.now();
  const target = kind === 'quick' ? 9_400 : 412_000;
  const p = { archive_entries: 0, yara_files: 0, files_discovered: 0, files_scanned: 0, files_from_cache: 0, files_skipped: 0, bytes_read: 0, threats: 0, elapsed_ms: 0, walking_done: false, paused: false, current_path: '' };
  const paths = ['C:\\Users\\Max\\Downloads\\setup_tools_v3.msi', 'C:\\Users\\Max\\AppData\\Local\\Temp\\tmp81F2.tmp', 'C:\\Program Files\\Mozilla Firefox\\xul.dll', 'C:\\Users\\Max\\Desktop\\Project\\report.docx'];
  let tick = 0;
  const t = setInterval(() => {
    if (paused) { p.paused = true; emit('scan-progress', { ...p }); return; }
    p.paused = false; tick++;
    p.elapsed_ms = Date.now() - start;
    p.files_discovered = Math.min(target, p.files_discovered + 2200);
    p.walking_done = p.files_discovered >= target;
    p.files_scanned = Math.min(p.files_discovered, p.files_scanned + 1300);
    p.files_from_cache = Math.floor(p.files_scanned * 0.62);
    p.archive_entries = Math.floor(p.files_scanned * 0.05);
    p.yara_files = Math.floor(p.files_scanned * 0.18);
    p.bytes_read += 96 * 1024 * 1024;
    p.current_path = paths[tick % paths.length];
    if (tick === 6 || tick === 11) { emit('scan-threat', detections[tick === 6 ? 0 : 1]); p.threats++; }
    emit('scan-progress', { ...p });
    if (cancelled || (p.walking_done && p.files_scanned >= target)) {
      clearInterval(t);
      scanning = false;
      lastScan = { started_unix: Math.floor(start / 1000), duration_ms: p.elapsed_ms, roots: ['C:\\'], profile: settings.profile, threads: 4, files_scanned: p.files_scanned, files_from_cache: p.files_from_cache, files_skipped: 12, bytes_read: p.bytes_read, archive_entries: p.archive_entries, yara_files: p.yara_files, yara_rules: 3412, detections: detections.slice(0, p.threats), cancelled };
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
          return r({ version: '0.3.0', platform: import.meta.env.VITE_MOCK_PLATFORM || 'windows x86_64', db: { sha256_count: 1_084_211, md5_count: 0, names_count: 1, created_unix: now() - 5400, file_size: 40_640_212 }, yara: { rules: 3412, skipped: 37, compiled_unix: now() - 5400 }, last_scan: lastScan, audit_score: audit?.score ?? null, audit_issues: audit ? audit.findings.filter((f) => f.status === 'fail' || f.status === 'warn').length : null, quarantine_count: quarantine.length, scanning, updating: false });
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
        case 'get_app_update': return r(null);
        case 'get_current_scan': return r(null);
        case 'android_permissions': return r(String(import.meta.env.VITE_MOCK_PLATFORM).startsWith('android') ? { ...mockPerms } : null);
        case 'request_permission': mockPerms[args.name as keyof typeof mockPerms] = true; return r(undefined);
        case 'uninstall_app': return r(undefined);
        case 'list_autostart': return r([
          { location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', name: 'WinUpdateHelper', command: 'powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi', files: [], suspicious: ['encoded-powershell', 'hidden-window'] },
          { location: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', name: 'SecurityHealth', command: '%windir%\\system32\\SecurityHealthSystray.exe', files: [], suspicious: [] },
          { location: 'Task Scheduler', name: 'OneDrive Standalone Update Task', command: '"C:\\Users\\Max\\AppData\\Local\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe"', files: [], suspicious: [] },
        ]);
        case 'check_app_update': {
          const u = { version: '0.2.0', current_version: '0.1.0', notes: 'YARA rules and scheduled scans', date: null };
          setTimeout(() => emit('app-update-available', u), 0);
          return r(u);
        }
        case 'install_app_update':
          emit('app-update-installing', '0.2.0');
          [1, 2, 3, 4].forEach((i) => setTimeout(() => emit('app-update-progress', { downloaded: i * 2_000_000, total: 8_000_000 }), i * 500));
          return r(undefined);
        case 'get_paths': return r({ data_dir: 'C:\\Users\\Max\\AppData\\Local\\LTS', feeds_dir: 'C:\\Users\\Max\\AppData\\Local\\LTS\\feeds', quick_scan: [], full_scan: ['C:\\'] });
        case 'update_db':
          setTimeout(() => emit('update-progress', { phase: 'download', source: 'MalwareBazaar (48 h)', bytes: 1_400_000 }), 300);
          setTimeout(() => emit('update-progress', { phase: 'build' }), 1500);
          setTimeout(() => emit('update-done', { info: { sha256_count: 1_084_211, md5_count: 0, names_count: 1, created_unix: now(), file_size: 40_640_212 }, errors: [], sources: [{ source: 'bazaar_full_sha256.zip', sha256: 1_083_520, md5: 0, skipped_lines: 9 }, { source: 'bazaar_recent_sha256.txt', sha256: 691, md5: 0, skipped_lines: 9 }] }), 2600);
          return r(undefined);
      }
      throw new Error('Mock: unknown command ' + cmd);
    },
  });
  // preview controls for screenshots
  (window as any).__lts = { emit, runScan };
}
