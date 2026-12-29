import type { NetworkPreset } from './types'

export function formatBytes(bytes: number | undefined | null): string {
  const value = Math.max(0, Number(bytes) || 0)
  if (value < 1024) return `${Math.round(value)} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let num = value / 1024
  let idx = 0
  while (num >= 1024 && idx < units.length - 1) {
    num /= 1024
    idx++
  }
  return `${num >= 100 ? num.toFixed(0) : num >= 10 ? num.toFixed(1) : num.toFixed(2)} ${units[idx]}`
}

export function formatSpeed(bytesPerSec: number | undefined | null): string {
  return `${formatBytes(bytesPerSec)}/s`
}

export function formatLatency(ms: number | undefined | null): { text: string; tone: 'fast' | 'mid' | 'slow' | 'timeout' | 'idle' } {
  if (ms === undefined || ms === null || ms === 0) return { text: '—', tone: 'idle' }
  if (ms < 0) return { text: 'Timeout', tone: 'timeout' }
  if (ms < 180) return { text: `${ms} ms`, tone: 'fast' }
  if (ms < 450) return { text: `${ms} ms`, tone: 'mid' }
  return { text: `${ms} ms`, tone: 'slow' }
}

export function presetFromStatus(proxy: boolean, tun: boolean): NetworkPreset {
  if (proxy && tun) return 'proxy_tun'
  if (proxy) return 'proxy'
  if (tun) return 'tun'
  return 'direct'
}

export function logoPathForMode(preset: NetworkPreset, isLight: boolean): string {
  switch (preset) {
    case 'proxy_tun':
      return '/icons/logo-mark-proxy-tun.png'
    case 'proxy':
      return '/icons/logo-mark-proxy.png'
    case 'tun':
      return '/icons/logo-mark-tun.png'
    default:
      return isLight ? '/icons/logo-mark-direct-light.png' : '/icons/logo-mark-direct-dark.png'
  }
}

export function presetAccentHex(preset: NetworkPreset): string {
  switch (preset) {
    case 'proxy':
      return '#0ea5e9'
    case 'tun':
      return '#f59e0b'
    case 'proxy_tun':
      return '#8b5cf6'
    default:
      return '#64748b'
  }
}

export function protocolBadgeTone(proto: string): string {
  switch (proto.toLowerCase()) {
    case 'vless':
      return 'bg-sky-500/15 text-sky-400 border-sky-500/25'
    case 'hysteria2':
    case 'hy2':
      return 'bg-violet-500/15 text-violet-400 border-violet-500/25'
    case 'tuic':
      return 'bg-indigo-500/15 text-indigo-400 border-indigo-500/25'
    case 'trojan':
      return 'bg-amber-500/15 text-amber-400 border-amber-500/25'
    case 'anytls':
      return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/25'
    case 'mieru':
    case 'naive':
      return 'bg-cyan-500/15 text-cyan-400 border-cyan-500/25'
    default:
      return 'bg-slate-500/15 text-slate-400 border-slate-500/25'
  }
}
