// Device type guesses for the network check (from the open services and the host name).
import type { NetDevice } from './api';
import { t } from './i18n.svelte';

/** Services that are risky when reachable in a home network. */
export const RISKY = new Set([21, 23, 1883, 3306, 3389, 5432, 5900, 6379, 9200, 27017, 554]);

export interface DeviceKind {
  icon: string;
  label: string;
}

export function deviceKind(d: NetDevice): DeviceKind {
  const ports = new Set(d.services.map((s) => s.port));
  const name = (d.hostname ?? '').toLowerCase();
  if (d.is_gateway) return { icon: 'router', label: t('Router') };
  if (d.is_self) return { icon: 'check', label: t('This device') };
  if (ports.has(62078) || /iphone|ipad|android|galaxy|pixel|phone|handy/.test(name)) return { icon: 'phone', label: t('Phone / tablet') };
  if (ports.has(9100) || ports.has(631) || ports.has(515) || /print|drucker|laserjet|epson|brother|canon/.test(name)) return { icon: 'printer', label: t('Printer') };
  if (ports.has(554) || /cam|ipc|reolink|hikvision|dahua/.test(name)) return { icon: 'camera', label: t('Camera') };
  if (ports.has(8008) || /tv|chromecast|roku|firetv|bravia|sonos|echo/.test(name)) return { icon: 'tv', label: t('TV / media') };
  if (ports.has(1883) || /esp|shelly|tasmota|tuya|hue/.test(name)) return { icon: 'chip', label: t('Smart home') };
  if (ports.has(3389) || /desktop|laptop|-pc|notebook|macbook/.test(name)) return { icon: 'pc', label: t('Computer') };
  if (ports.has(445) || ports.has(22) || ports.has(5000) || ports.has(3306) || /nas|server|unraid|synology|truenas|pi/.test(name))
    return { icon: 'server', label: t('Server / NAS') };
  return { icon: 'wifi', label: t('Device') };
}

/** Number of risky services a device offers. */
export const riskCount = (d: NetDevice) => d.services.filter((s) => RISKY.has(s.port) || (d.is_gateway && s.port === 23)).length;
