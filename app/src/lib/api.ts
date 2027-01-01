// Typed bridge to the Rust backend (Tauri commands and events).
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export type Profile = 'eco' | 'balanced' | 'turbo';
export type ScanKind = 'quick' | 'full' | 'custom';
export type LangPref = 'auto' | 'en' | 'de';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type FindingStatus = 'pass' | 'fail' | 'warn' | 'info';

export interface DbInfo {
  sha256_count: number;
  md5_count: number;
  names_count: number;
  created_unix: number;
  file_size: number;
}

export interface ScanProgress {
  files_discovered: number;
  files_scanned: number;
  files_from_cache: number;
  files_skipped: number;
  bytes_read: number;
  threats: number;
  archive_entries: number;
  yara_files: number;
  elapsed_ms: number;
  walking_done: boolean;
  paused: boolean;
  current_path: string;
}

export interface Detection {
  path: string;
  name: string;
  kind: 'signature' | 'heuristic' | 'test' | 'rule';
  sha256: string | null;
  size: number;
  reason: string | null;
  archive_entry: string | null;
  app?: string | null;
}

export interface ScanSummary {
  started_unix: number;
  duration_ms: number;
  roots: string[];
  profile: Profile;
  threads: number;
  files_scanned: number;
  files_from_cache: number;
  files_skipped: number;
  bytes_read: number;
  archive_entries: number;
  yara_files: number;
  yara_rules: number;
  detections: Detection[];
  cancelled: boolean;
}

export interface Finding {
  id: string;
  category: string;
  title: string;
  status: FindingStatus;
  severity: Severity;
  detail: string;
  remediation: string | null;
}

export interface AuditReport {
  platform: string;
  timestamp_unix: number;
  duration_ms: number;
  score: number;
  findings: Finding[];
}

export interface Overview {
  version: string;
  platform: string;
  db: DbInfo;
  yara: { rules: number; skipped: number; compiled_unix: number };
  last_scan: ScanSummary | null;
  audit_score: number | null;
  audit_issues: number | null;
  quarantine_count: number;
  scanning: boolean;
  updating: boolean;
  self_update: boolean; // false: the system installs updates (NixOS)
}

export interface QuarantineItem {
  id: string;
  original_path: string;
  detection: string;
  quarantined_unix: number;
  size: number;
  sha256: string;
}

export interface Settings {
  profile: Profile;
  max_file_size_mb: number;
  heuristics: boolean;
  excludes: string[];
  abuse_ch_auth_key: string | null;
  clamav_mirror: string | null;
  auto_update: boolean;
  animations: boolean;
  auto_install_updates: boolean;
  language: LangPref;
  scan_archives: boolean;
  scan_processes: boolean;
  scan_autostart: boolean;
  start_with_system: boolean;
  close_to_tray: boolean;
  notifications: boolean;
  schedule: { interval: 'off' | 'daily' | 'weekly'; kind: 'quick' | 'full'; hour: number };
  yara: boolean;
  clamav_pattern_limit: number;
  onboarded: boolean;
}

export interface AndroidPermissions {
  notifications: boolean;
  allFiles: boolean;
  battery: boolean;
  location: boolean;
  localNetwork: boolean;
}

export type WifiSecurity = 'open' | 'wep' | 'wpa' | 'wpa2' | 'wpa3' | 'owe' | 'enterprise' | 'unknown';

export interface WifiNetwork {
  ssid: string;
  bssid: string | null;
  security: WifiSecurity;
  signal: number | null;
  channel: number | null;
}

export interface NetDevice {
  ip: string;
  hostname: string | null;
  mac: string | null;
  services: { port: number; name: string }[];
  is_gateway: boolean;
  is_self: boolean;
  upnp: string | null;
}

export interface NetReport {
  lan: { interface: string; ip: string | null; prefix: number; gateway: string | null; gateway_mac: string | null; dns: string[]; wireless: boolean; blocked?: boolean } | null;
  wifi: { connected: WifiNetwork | null; nearby: WifiNetwork[]; note: string | null };
  devices: NetDevice[];
  findings: Finding[];
  score: number;
  hosts_probed: number;
  duration_ms: number;
  timestamp_unix: number;
}

export interface Remote {
  ip: string;
  port: number;
  host: string | null;
  org: string | null;
  scope: 'local' | 'lan' | 'internet';
  service: string | null;
  unusual: boolean;
  count: number;
  country: string | null;
}

export interface ProgramConnections {
  program: string;
  pids: number[];
  remotes: Remote[];
  internet: number;
  lan: number;
}

export interface ConnectionReport {
  programs: ProgramConnections[];
  total: number;
  internet: number;
  orgs: [string, number][];
  countries: [string, number][];
  home: string | null;
  geo: boolean;
  timestamp_unix: number;
  note: string | null;
}

export interface AppTraffic {
  label: string;
  package: string;
  shared: boolean;
  rxWifi: number;
  txWifi: number;
  rxMobile: number;
  txMobile: number;
}

export interface Traffic {
  permission: boolean;
  hours: number;
  apps: AppTraffic[];
}

export interface NetProgress {
  phase: 'discover' | 'services' | 'names';
  done: number;
  total: number;
  devices: number;
}

export interface AutostartEntry {
  location: string;
  name: string;
  command: string;
  files: string[];
  suspicious: string[];
}

export interface CurrentScan {
  kind: ScanKind;
  scheduled: boolean;
  progress: ScanProgress | null;
  detections: Detection[];
}

export interface AppUpdate {
  version: string;
  current_version: string;
  notes: string | null;
  date: string | null;
}

export interface AppUpdateProgress {
  downloaded: number;
  total: number | null;
}

export interface ImportStats {
  source: string;
  sha256: number;
  md5: number;
  skipped_lines: number;
}

export type UpdateEvent = { phase: 'download'; source: string; bytes: number } | { phase: 'build' };

export interface UpdateDone {
  info: DbInfo;
  yara_rules: number;
  errors: string[];
  sources: ImportStats[];
}

export interface Paths {
  data_dir: string;
  feeds_dir: string;
  quick_scan: string[];
  full_scan: string[];
}

/** Swappable backend (real Tauri or a mock for the browser preview). */
export interface Backend {
  invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  listen<T>(event: string, cb: (payload: T) => void): Promise<() => void>;
}

let backend: Backend = {
  invoke: (cmd, args) => invoke(cmd, args),
  listen: (event, cb) => listen(event, (e) => cb(e.payload as never)),
};

export function setBackend(b: Backend) {
  backend = b;
}

export const on = <T>(event: string, cb: (payload: T) => void) => backend.listen<T>(event, cb);

export const api = {
  overview: () => backend.invoke<Overview>('get_overview'),
  startScan: (kind: ScanKind, paths?: string[], profile?: Profile) =>
    backend.invoke<void>('start_scan', { kind, paths, profile }),
  controlScan: (action: 'pause' | 'resume' | 'cancel') => backend.invoke<void>('control_scan', { action }),
  history: () => backend.invoke<ScanSummary[]>('get_history'),
  runAudit: () => backend.invoke<AuditReport>('run_audit'),
  lastAudit: () => backend.invoke<AuditReport | null>('get_last_audit'),
  updateDb: (importPath?: string) => backend.invoke<void>('update_db', { import: importPath ?? null }),
  quarantine: (items: { path: string; name: string }[]) =>
    backend.invoke<{ moved: QuarantineItem[]; failed: string[] }>('quarantine_files', { items }),
  listQuarantine: () => backend.invoke<QuarantineItem[]>('list_quarantine'),
  restore: (id: string) => backend.invoke<string>('restore_quarantine', { id }),
  deleteQuarantined: (id: string) => backend.invoke<void>('delete_quarantine', { id }),
  settings: () => backend.invoke<Settings>('get_settings'),
  saveSettings: (settings: Settings) => backend.invoke<void>('save_settings', { settings }),
  paths: () => backend.invoke<Paths>('get_paths'),
  checkAppUpdate: () => backend.invoke<AppUpdate | null>('check_app_update'),
  installAppUpdate: () => backend.invoke<void>('install_app_update'),
  appUpdate: () => backend.invoke<AppUpdate | null>('get_app_update'),
  currentScan: () => backend.invoke<CurrentScan | null>('get_current_scan'),
  autostart: () => backend.invoke<AutostartEntry[]>('list_autostart'),
  uninstallApp: (pkg: string) => backend.invoke<void>('uninstall_app', { package: pkg }),
  androidPermissions: () => backend.invoke<AndroidPermissions | null>('android_permissions'),
  runNetscan: () => backend.invoke<NetReport>('run_netscan'),
  cancelNetscan: () => backend.invoke<void>('cancel_netscan'),
  listConnections: () => backend.invoke<ConnectionReport>('list_connections'),
  appTraffic: () => backend.invoke<Traffic | null>('app_traffic'),
  lastNetscan: () => backend.invoke<NetReport | null>('get_last_netscan'),
  requestPermission: (name: keyof AndroidPermissions | 'locationSettings' | 'usage') => backend.invoke<void>('request_permission', { name }),
};
