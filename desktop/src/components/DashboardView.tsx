import { RefreshCw, Trash2 } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'

import { GlassButton, GlassButtonGroup, GlassButtonGroupItem } from '@/components/liquid-glass'
import { Switch } from '@/components/liquid-glass/controls/Switch'
import { toast } from '@/components/liquid-glass/glass-toast'
import { NumberTicker, SpotlightGroup } from '@/components/MicroInteractions'
import { wingApi } from '@/lib/api'
import { formatBytes, formatSpeed } from '@/lib/format'
import type { StatsPayload, WingStatus } from '@/lib/types'

export function DashboardView({ status }: { status: WingStatus }) {
  const [stats, setStats] = useState<StatsPayload | null>(null)
  const [privacy, setPrivacy] = useState(true)
  const [loading, setLoading] = useState(false)

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const data = await wingApi.getStats(false)
      setStats(data)
    } catch {
      // ignore transient error
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
    const timer = window.setInterval(() => {
      void refresh()
    }, 3500)
    return () => window.clearInterval(timer)
  }, [refresh])

  const sessions = stats?.trafficSessions || []
  const logs = stats?.logs || []

  const nodeTotals = new Map<string, number>()
  for (const s of sessions) {
    if (s.nodeBytes && typeof s.nodeBytes === 'object') {
      for (const [k, v] of Object.entries(s.nodeBytes)) {
        nodeTotals.set(k, (nodeTotals.get(k) || 0) + (Number(v) || 0))
      }
    }
  }
  const topNodeTraffic = Array.from(nodeTotals.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)

  const totalProxyTraffic = (stats?.totalIn || 0) + (stats?.totalOut || 0)

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pr-0.5">
      <SpotlightGroup className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="wing-spotlight-card flex flex-col gap-1.5 p-4">
          <span className="text-xs font-medium text-[var(--ink-secondary)]">进程内存</span>
          <NumberTicker
            value={stats?.memAlloc || 0}
            format={(v) => formatBytes(v)}
            className="text-2xl font-semibold tracking-tight"
          />
        </div>
        <div className="wing-spotlight-card flex flex-col gap-1.5 p-4">
          <span className="text-xs font-medium text-[var(--ink-secondary)]">活动连接</span>
          <NumberTicker
            value={status.connections ?? stats?.connections ?? 0}
            format={(v) => String(Math.round(v))}
            className="text-2xl font-semibold tracking-tight"
          />
        </div>
        <div className="wing-spotlight-card flex flex-col gap-1.5 p-4">
          <span className="text-xs font-medium text-[var(--ink-secondary)]">本次流量</span>
          <NumberTicker
            value={totalProxyTraffic}
            format={(v) => formatBytes(v)}
            className="text-2xl font-semibold tracking-tight"
          />
        </div>
        <div className="wing-spotlight-card flex flex-col gap-1.5 p-4">
          <span className="text-xs font-medium text-[var(--ink-secondary)]">当前速率</span>
          <NumberTicker
            value={(status.speedIn || 0) + (status.speedOut || 0)}
            format={(v) => formatSpeed(v)}
            className="text-2xl font-semibold tracking-tight"
          />
        </div>
      </SpotlightGroup>

      <section className="wing-panel flex flex-col gap-3 p-4">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">流量历史</h2>
          <GlassButton
            size="sm"
            icon={<RefreshCw className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />}
            iconPosition="start"
            onClick={() => void refresh()}
          >
            刷新
          </GlassButton>
        </div>

        {topNodeTraffic.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {topNodeTraffic.map(([name, bytes]) => (
              <span
                key={name}
                className="wing-tabular inline-flex items-center gap-2 rounded-full border border-[var(--surface-border)] bg-[var(--surface-panel-strong)] px-3 py-1 text-xs"
              >
                <span className="max-w-[180px] truncate">{name}</span>
                <span className="font-mono text-[11px] text-[var(--ink-secondary)]">
                  {formatBytes(bytes)}
                </span>
              </span>
            ))}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--surface-border)] text-[var(--ink-muted)]">
                <th className="py-2 pr-3 font-medium">日期</th>
                <th className="py-2 pr-3 font-medium">开始</th>
                <th className="py-2 pr-3 font-medium">结束</th>
                <th className="py-2 pr-3 font-medium">模式</th>
                <th className="py-2 pr-3 font-medium">代理</th>
                <th className="py-2 pr-3 font-medium">总计</th>
                <th className="py-2 font-medium">状态</th>
              </tr>
            </thead>
            <tbody className="wing-tabular divide-y divide-[var(--surface-border)]">
              {sessions.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-[var(--ink-muted)]">
                    暂无记录
                  </td>
                </tr>
              ) : (
                sessions.slice(0, 30).map((s, idx) => {
                  const proxyBytes = Number(s.proxyBytes ?? (Number(s.proxyIn || 0) + Number(s.proxyOut || 0)))
                  const totalBytes = Number(s.totalBytes ?? proxyBytes + Number(s.directBytes || 0))
                  return (
                    <tr key={s.id || idx} className="hover:bg-white/[0.03]">
                      <td className="py-2 pr-3">{String(s.date || '—')}</td>
                      <td className="py-2 pr-3 font-mono">{String(s.startTime || '—')}</td>
                      <td className="py-2 pr-3 font-mono">{String(s.endTime || '—')}</td>
                      <td className="py-2 pr-3">{String(s.mode || '—')}</td>
                      <td className="py-2 pr-3 font-mono">{formatBytes(proxyBytes)}</td>
                      <td className="py-2 pr-3 font-mono">{formatBytes(totalBytes)}</td>
                      <td className="py-2">{s.active ? '进行中' : String(s.status || '已结束')}</td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="wing-panel flex flex-col gap-3 p-4">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">连接日志</h2>
          <div className="flex items-center gap-3">
            <Switch
              label="隐私模式"
              labelSide="left"
              size="sm"
              checked={privacy}
              onChange={async () => {
                try {
                  const res = await wingApi.togglePrivacy()
                  setPrivacy(res.enabled)
                  void refresh()
                } catch {
                  toast.error('切换失败')
                }
              }}
            />
            <GlassButtonGroup aria-label="日志操作" size="sm">
              <GlassButtonGroupItem
                reveal="清空"
                onClick={async () => {
                  await wingApi.clearLogs()
                  void refresh()
                }}
              >
                <Trash2 className="size-3.5" />
              </GlassButtonGroupItem>
            </GlassButtonGroup>
          </div>
        </div>
        {logs.length === 0 ? (
          <div className="py-5 text-center text-xs text-[var(--ink-muted)]">
            {privacy ? '隐私模式已开启' : '暂无连接'}
          </div>
        ) : (
          <div className="flex max-h-56 flex-col gap-1 overflow-y-auto font-mono text-xs">
            {logs.slice(0, 80).map((item) => (
              <div
                key={item.id}
                className="wing-tabular flex items-center justify-between gap-2 rounded-lg bg-[var(--surface-panel-strong)] px-3 py-1.5"
              >
                <span className="truncate">{item.target}</span>
                <div className="flex shrink-0 items-center gap-3 text-[11px] text-[var(--ink-secondary)]">
                  <span>{item.node}</span>
                  <span>↓ {formatBytes(item.in)}</span>
                  <span>↑ {formatBytes(item.out)}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
