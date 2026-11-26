import { locale, t } from './i18n.svelte';

export const num = (n: number) => new Intl.NumberFormat(locale()).format(n);

export function bytes(b: number): string {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${b} B` : `${v.toLocaleString(locale(), { maximumFractionDigits: 1 })} ${u[i]}`;
}

export function duration(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${s % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

export function ago(unix: number): string {
  if (!unix) return t('never');
  const d = Date.now() / 1000 - unix;
  if (d < 60) return t('just now');
  if (d < 3600) return t('{n} min ago', { n: Math.floor(d / 60) });
  if (d < 86400) return t('{n} h ago', { n: Math.floor(d / 3600) });
  const days = Math.floor(d / 86400);
  return days === 1 ? t('yesterday') : t('{n} days ago', { n: days });
}

export function dateTime(unix: number): string {
  return new Date(unix * 1000).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' });
}

const severity: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
export const severityLabel = (s: string) => t(severity[s] ?? s);

const profiles: Record<string, string> = { eco: 'Eco', balanced: 'Balanced', turbo: 'Turbo' };
export const profileLabel = (p: string) => t(profiles[p] ?? p);
