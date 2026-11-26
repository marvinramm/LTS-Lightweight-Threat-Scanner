const nf = new Intl.NumberFormat('de-DE');

export const num = (n: number) => nf.format(n);

export function bytes(b: number): string {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${b} B` : `${v.toLocaleString('de-DE', { maximumFractionDigits: 1 })} ${u[i]}`;
}

export function duration(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${s % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

export function ago(unix: number): string {
  if (!unix) return 'nie';
  const d = Date.now() / 1000 - unix;
  if (d < 60) return 'gerade eben';
  if (d < 3600) return `vor ${Math.floor(d / 60)} min`;
  if (d < 86400) return `vor ${Math.floor(d / 3600)} h`;
  const days = Math.floor(d / 86400);
  return days === 1 ? 'gestern' : `vor ${days} Tagen`;
}

export function dateTime(unix: number): string {
  return new Date(unix * 1000).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
}

export const severityLabel: Record<string, string> = {
  critical: 'Kritisch',
  high: 'Hoch',
  medium: 'Mittel',
  low: 'Niedrig',
  info: 'Info',
};

export const profileLabel: Record<string, string> = { eco: 'Eco', balanced: 'Ausgewogen', turbo: 'Turbo' };
