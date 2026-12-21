import type { TunnelMode } from '../types';

export function modeLabel(mode: TunnelMode): string {
  if (mode === 'slowdns') return 'SlowDNS';
  if (mode === 'udpcustom') return 'UDP Custom';
  return 'SSH HTTP / TLS';
}

export function typeShortLabel(mode: TunnelMode): string {
  if (mode === 'slowdns') return 'SlowDNS';
  if (mode === 'udpcustom') return 'UDP Custom';
  return 'SSH HTTP';
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

export function formatSeconds(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return '00:00:00';
  const total = Math.floor(sec);
  const hrs = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  return [hrs, mins, secs].map((v) => String(v).padStart(2, '0')).join(':');
}

export function bytesPerSecToMbps(raw: string | undefined, fallbackBytes: number): string {
  const n = Number(raw);
  const bps = Number.isFinite(n) && n >= 0 ? n : fallbackBytes;
  const mbps = (bps * 8) / 1_000_000;
  if (Number.isInteger(mbps)) return String(mbps);
  return mbps.toFixed(4).replace(/0+$/, '').replace(/\.$/, '');
}
