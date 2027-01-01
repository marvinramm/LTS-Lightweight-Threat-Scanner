// Simulated backend for the browser preview (`VITE_MOCK=1 npm run dev`).
// Not included in production builds.
import { setBackend, type AuditReport, type Detection, type QuarantineItem, type ScanSummary, type Settings } from './api';

type Cb = (p: unknown) => void;
const listeners = new Map<string, Set<Cb>>();
const emit = (ev: string, p: unknown) => listeners.get(ev)?.forEach((cb) => cb(p));
const now = () => Math.floor(Date.now() / 1000);

let settings: Settings = {
  profile: 'balanced', max_file_size_mb: 512, heuristics: true, excludes: [], abuse_ch_auth_key: import.meta.env.VITE_MOCK_SHOTS === '1' ? 'demo-key' : null,
  clamav_mirror: null, auto_update: true, animations: true, auto_install_updates: true, language: 'auto',
  scan_archives: true, scan_processes: true, scan_autostart: true, start_with_system: true, close_to_tray: true,
  notifications: true, schedule: { interval: 'weekly', kind: 'quick', hour: 12 }, yara: true, clamav_pattern_limit: 10000, onboarded: import.meta.env.VITE_MOCK_WELCOME !== '1',
};
let audit: AuditReport | null = null;
const mockPerms = { notifications: false, battery: false, allFiles: false, location: false, localNetwork: false, usage: false };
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

async function netscan() {
  const steps: [string, number][] = [['discover', 1265], ['services', 270], ['names', 10]];
  for (const [phase, total] of steps) {
    for (let i = 1; i <= 5; i++) {
      await new Promise((res) => setTimeout(res, 350));
      emit('netscan-progress', { phase, done: Math.round((total * i) / 5), total, devices: 10 });
    }
  }
  const dev = (ip: string, hostname: string | null, mac: string, ports: [number, string][], extra: object = {}) => ({ ip, hostname, mac, services: ports.map(([port, name]) => ({ port, name })), is_gateway: false, is_self: false, upnp: null, ...extra });
  const de = navigator.language.startsWith('de') && settings.language !== 'en';
  const f = (id: string, category: string, title: string, status: string, severity: string, detail: string, remediation: string | null = null) => ({ id, category, title, status, severity, detail, remediation });
  return {
    lan: { interface: 'WLAN', ip: '192.168.178.42', prefix: 24, gateway: '192.168.178.1', gateway_mac: '3c:a6:2f:11:22:33', dns: ['192.168.178.1'], wireless: true },
    wifi: { connected: { ssid: 'FRITZ!Box 7590 XY', bssid: '3c:a6:2f:11:22:34', security: 'wpa2', signal: 78, channel: 44 }, nearby: [
      { ssid: 'FRITZ!Box 7590 XY', bssid: '3c:a6:2f:11:22:34', security: 'wpa2', signal: 78, channel: 44 },
      { ssid: 'FRITZ!Box 7590 XY', bssid: 'de:ad:be:ef:00:01', security: 'open', signal: 51, channel: 6 },
      { ssid: 'Telekom_FON', bssid: null, security: 'open', signal: 34, channel: 1 },
      { ssid: 'Vodafone-8C21', bssid: null, security: 'wpa3', signal: 22, channel: 36 },
    ], note: null },
    devices: [
      dev('192.168.178.1', 'fritz.box', '3c:a6:2f:11:22:33', [[53, 'DNS'], [80, 'HTTP'], [443, 'HTTPS'], [49152, 'UPnP']], { is_gateway: true, upnp: 'IGD FRITZ!Box 7590 UPnP/1.0' }),
      dev('192.168.178.20', 'nas', '00:11:32:aa:bb:cc', [[22, 'SSH'], [80, 'HTTP'], [445, 'SMB'], [5000, 'UPnP/HTTP']]),
      dev('192.168.178.31', 'ipcam-garten', 'a0:9f:10:12:34:56', [[23, 'Telnet'], [80, 'HTTP'], [554, 'RTSP']]),
      dev('192.168.178.35', 'hp-laserjet', '9c:8e:99:01:02:03', [[80, 'HTTP'], [631, 'IPP'], [9100, 'Printer']]),
      dev('192.168.178.42', null, '', [], { is_self: true, mac: null }),
      dev('192.168.178.50', 'iphone-anna', '6a:11:22:33:44:55', [[62078, 'iOS sync']]),
      dev('192.168.178.61', null, 'b8:27:eb:99:88:77', [[1883, 'MQTT'], [8080, 'HTTP-Alt']]),
    ],
    findings: de ? [
      f('evil-twin', 'Wi-Fi', 'Netz mit gleichem Namen, aber anderer Verschlüsselung', 'fail', 'high', 'Neben „FRITZ!Box 7590 XY“ (WPA2) gibt es: de:ad:be:ef:00:01 (open). Typisch für einen „bösen Zwilling“, der Geräte in ein gefälschtes Netz lockt.', 'Nicht mit dem Duplikat verbinden. Ist es kein eigener Repeater: WLAN-Passwort ändern und Router prüfen.'),
      f('lan-23', 'Netzwerk', 'Telnet (unverschlüsselter Fernzugang) im Netzwerk', 'warn', 'high', 'Erreichbar auf Port 23: ipcam-garten (192.168.178.31)', 'Dienst abschalten, wenn er nicht gebraucht wird, sonst mit starkem Passwort/TLS absichern und das Gerät aktuell halten. Kameras: Standardpasswort ändern.'),
      f('router-upnp', 'Netzwerk', 'UPnP-Portfreigaben am Router aktiv', 'warn', 'medium', 'Jedes Gerät im Netz – auch Schadsoftware – kann ungefragt Ports ins Internet öffnen.', 'UPnP/„automatische Portfreigabe“ im Router deaktivieren, sofern keine Konsole oder App es wirklich braucht.'),
      f('lan-1883', 'Netzwerk', 'MQTT ohne TLS (Smart Home) im Netzwerk', 'warn', 'low', 'Erreichbar auf Port 1883: 192.168.178.61'),
      f('lan-devices', 'Netzwerk', 'Geräte im Netzwerk', 'info', 'info', '6 Gerät(e) in 192.168.178.42/24 gefunden – prüfe, ob du alle kennst.'),
      f('open-nearby', 'Wi-Fi', 'Offene WLANs in der Nähe', 'info', 'low', 'FRITZ!Box 7590 XY, Telekom_FON – ohne VPN besser nicht verbinden.'),
      f('arp-spoof', 'Netzwerk', 'Keine Hinweise auf ARP-Spoofing', 'pass', 'critical', 'Die Hardware-Adresse des Routers 3c:a6:2f:11:22:33 gehört nur dem Router.'),
      f('wifi-security', 'Wi-Fi', 'WLAN mit WPA2 verschlüsselt', 'pass', 'high', '„FRITZ!Box 7590 XY“ ist verschlüsselt. WPA3 wäre noch besser, wenn alle Geräte es unterstützen.'),
    ] : [
      f('evil-twin', 'Wi-Fi', 'Network with the same name but different encryption', 'fail', 'high', 'Next to "FRITZ!Box 7590 XY" (WPA2) there is: de:ad:be:ef:00:01 (open). This is typical for an "evil twin" that lures devices into a fake network.', "Don't connect to the duplicate. If it isn't your own repeater, change your Wi-Fi password and check the router."),
      f('lan-23', 'Network', 'Telnet (unencrypted remote login) in the network', 'warn', 'high', 'Reachable on port 23: ipcam-garten (192.168.178.31)', 'Disable the service if it isn\'t needed. Cameras: change the default password.'),
      f('router-upnp', 'Network', 'UPnP port forwarding enabled on the router', 'warn', 'medium', 'Every device in the network – including malware – can open ports to the internet without asking.'),
      f('lan-devices', 'Network', 'Devices in the network', 'info', 'info', '6 device(s) found in 192.168.178.42/24 – check that you know all of them.'),
      f('arp-spoof', 'Network', 'No signs of ARP spoofing', 'pass', 'critical', "The router's hardware address 3c:a6:2f:11:22:33 belongs only to the router."),
      f('wifi-security', 'Wi-Fi', 'Wi-Fi encrypted with WPA2', 'pass', 'high', '"FRITZ!Box 7590 XY" is encrypted.'),
    ],
    score: 71, hosts_probed: 253, duration_ms: 6420, timestamp_unix: now(),
  };
}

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
  const paths: string[] = ['C:\\Users\\Max\\Downloads\\setup_tools_v3.msi', 'C:\\Users\\Max\\AppData\\Local\\Temp\\tmp81F2.tmp', 'C:\\Program Files\\Mozilla Firefox\\xul.dll', 'C:\\Users\\Max\\Desktop\\Project\\report.docx'];
  const android = String(import.meta.env.VITE_MOCK_PLATFORM).startsWith('android');
  const apkPaths = ['/data/app/~~kX7d0aBqP2l9Zx_vY3w1Ug==/com.whatsapp-Hq1eYbV4xG9sT2mN8pLk0A==/base.apk', '/data/app/~~p3Jd8aZ0w7Q==/com.google.android.youtube-9fLkq2MZ1xV7cB3nW6sRtA==/split_config.arm64_v8a.apk', '/storage/emulated/0/Download/VeryLongFileNameWithoutAnySpacesThatShouldWrapNicely_2026-11-28.apk'];
  if (android) paths.splice(0, paths.length, ...apkPaths);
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
    if (tick === 6 || tick === 11) {
      const d = android ? { path: apkPaths[tick === 6 ? 0 : 2], name: tick === 6 ? 'Android.Banker.Anatsa (MalwareBazaar)' : 'Heuristic.Masquerade.DoubleExtension.VeryLongDetectionNameWithoutSpaces', kind: 'signature', sha256: 'c0ffee'.repeat(10), size: 12_345_678, reason: null, archive_entry: tick === 6 ? null : 'assets/payload/classes_dropper_stage2.dex', app: tick === 6 ? 'WhatsApp Business Mod Plus Extra Long Name' : null } : detections[tick === 6 ? 0 : 1];
      emit('scan-threat', d); p.threats++;
    }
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
          return r({ version: '0.6.5', platform: import.meta.env.VITE_MOCK_PLATFORM || 'windows x86_64', db: { sha256_count: 1_084_211, md5_count: 0, names_count: 1, created_unix: now() - 5400, file_size: 40_640_212 }, yara: { rules: 3412, skipped: 37, compiled_unix: now() - 5400 }, last_scan: lastScan, audit_score: audit?.score ?? null, audit_issues: audit ? audit.findings.filter((f) => f.status === 'fail' || f.status === 'warn').length : null, quarantine_count: quarantine.length, scanning, updating: false, self_update: !import.meta.env.VITE_MOCK_NIX });
        case 'get_settings': return r(structuredClone(settings));
        case 'save_settings': settings = args.settings; return r(undefined);
        case 'get_last_audit': return r(audit);
        case 'get_last_netscan': return r(null);
        case 'cancel_netscan': return r(undefined);
        case 'app_traffic': return r(String(import.meta.env.VITE_MOCK_PLATFORM).startsWith('android') ? (mockPerms.usage ? {
          permission: true, hours: 24, apps: [
            { label: 'YouTube', package: 'com.google.android.youtube', shared: false, rxWifi: 812_000_000, txWifi: 14_000_000, rxMobile: 120_000_000, txMobile: 3_000_000 },
            { label: 'WhatsApp', package: 'com.whatsapp', shared: false, rxWifi: 64_000_000, txWifi: 22_000_000, rxMobile: 9_000_000, txMobile: 4_000_000 },
            { label: 'Android system', package: '', shared: true, rxWifi: 41_000_000, txWifi: 6_000_000, rxMobile: 0, txMobile: 0 },
            { label: 'Chrome', package: 'com.android.chrome', shared: false, rxWifi: 33_000_000, txWifi: 2_100_000, rxMobile: 0, txMobile: 0 },
            { label: 'Taschenlampe Pro', package: 'com.flash.light.pro', shared: false, rxWifi: 1_200_000, txWifi: 8_400_000, rxMobile: 0, txMobile: 900_000 },
          ] } : { permission: false, hours: 24, apps: [] }) : null);
        case 'list_connections': return r({
          total: 23, internet: 19, timestamp_unix: now(), note: null, home: 'DE', geo: true,
          countries: [['US', 9], ['IE', 4], ['DE', 3], ['NL', 2], ['SE', 1], ['RU', 1], ['JP', 1], ['SG', 1]],
          orgs: [['Google', 7], ['Microsoft', 5], ['Cloudflare', 3], ['?', 2], ['Amazon AWS', 2]],
          programs: [
            { program: 'chrome.exe', pids: [4120], internet: 9, lan: 0, remotes: [
              { ip: '142.250.185.78', port: 443, host: 'fra16s52-in-f14.1e100.net', org: 'Google', scope: 'internet', service: 'HTTPS', unusual: false, count: 4, country: 'US' },
              { ip: '104.16.132.229', port: 443, host: null, org: null, scope: 'internet', service: 'HTTPS', unusual: false, count: 3 },
              { ip: '52.84.150.11', port: 443, host: 'server-52-84-150-11.fra56.r.cloudfront.net', org: 'Amazon CloudFront', scope: 'internet', service: 'HTTPS', unusual: false, count: 2 } ] },
            { program: 'OneDrive.exe', pids: [7788], internet: 5, lan: 0, remotes: [
              { ip: '13.107.42.12', port: 443, host: 'onedrive.live.com', org: 'Microsoft', scope: 'internet', service: 'HTTPS', unusual: false, count: 5 } ] },
            { program: 'svch0st.exe', pids: [9932], internet: 1, lan: 0, remotes: [
              { ip: '185.220.101.4', port: 4444, host: null, org: null, scope: 'internet', service: null, unusual: true, count: 1, country: 'RU' } ] },
            { program: 'Spotify.exe', pids: [5012], internet: 4, lan: 1, remotes: [
              { ip: '35.186.224.25', port: 443, host: 'ap-gew4.spotify.com', org: 'Spotify', scope: 'internet', service: 'HTTPS', unusual: false, count: 4, country: 'US' },
              { ip: '192.168.178.40', port: 8009, host: 'sonos-kueche', org: null, scope: 'lan', service: null, unusual: false, count: 1 } ] },
            { program: 'svchost.exe', pids: [1204], internet: 0, lan: 2, remotes: [
              { ip: '192.168.178.1', port: 53, host: 'fritz.box', org: null, scope: 'lan', service: 'DNS', unusual: false, count: 2 } ] },
          ] });
        case 'run_netscan': return r(await netscan());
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
        case 'request_permission': mockPerms[args.name as keyof typeof mockPerms] = true; setTimeout(() => document.dispatchEvent(new Event('visibilitychange')), 100); return r(undefined);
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
          if (import.meta.env.VITE_MOCK_UPDATE_WARN === '1') { setTimeout(() => emit('update-done', { info: { sha256_count: 1_084_211, md5_count: 0, names_count: 1, created_unix: now(), file_size: 40_640_212 }, yara_rules: 3412, errors: ['MalwareBazaar: no abuse.ch Auth-Key configured – add a free key in the settings to download the full database'], sources: [] }), 800); return r(undefined); }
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
