import { Network, Radar, RotateCw, Server, ShieldAlert } from 'lucide-react'
import { useState } from 'react'

import {
  GlassButton,
  GlassButtonGroup,
  GlassButtonGroupItem,
  GlassTabs,
} from '@/components/liquid-glass'
import { Switch } from '@/components/liquid-glass/controls/Switch'
import { GlassInput } from '@/components/liquid-glass/glass-input'
import { toast } from '@/components/liquid-glass/glass-toast'
import { SpotlightGroup } from '@/components/MicroInteractions'
import { requestTauriRestart, wingApi } from '@/lib/api'
import type { SystemConfig, ThemeMode, WingStatus } from '@/lib/types'

export function SettingsView({
  status,
  config,
  onConfigChange,
  onToggleProxy,
  onToggleTun,
  onToggleMode,
  onToggleWebRTC,
  onOpenRules,
  onOpenDNS,
}: {
  status: WingStatus
  config: SystemConfig
  onConfigChange: (next: SystemConfig) => void
  onToggleProxy: (enabled: boolean) => Promise<void>
  onToggleTun: (enabled: boolean) => Promise<void>
  onToggleMode: (global: boolean) => Promise<void>
  onToggleWebRTC: (enabled: boolean) => Promise<void>
  onOpenRules: () => void
  onOpenDNS: () => void
}) {
  const [section, setSection] = useState<'run' | 'prefs' | 'manage'>('run')
  const [portDraft, setPortDraft] = useState(config.proxyPort || '10808')
  const [sniffing, setSniffing] = useState(false)

  const patchConfig = async (partial: Partial<SystemConfig>) => {
    const optimistic = { ...config, ...partial }
    onConfigChange(optimistic)
    try {
      const res = await wingApi.saveSystemConfig(partial)
      if (!res.ok) {
        toast.error(res.msg || '保存失败')
        onConfigChange(config)
        return
      }
      toast.success('已保存')
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '保存失败')
      onConfigChange(config)
    }
  }

  const handleRestart = async (asAdmin: boolean) => {
    const handled = await requestTauriRestart(asAdmin)
    if (handled) return
    const res = asAdmin ? await wingApi.restartAdmin() : await wingApi.restart()
    if (!res.ok) toast.error(res.msg || '重启失败')
    else toast.info(res.msg || '正在重启')
  }

  const handleSniff = async () => {
    setSniffing(true)
    try {
      const res = await wingApi.sniffDirectDomains()
      if (!res.ok) {
        toast.error(res.msg || '嗅探失败')
        return
      }
      const added = res.added?.length || 0
      toast.success(added > 0 ? `已添加 ${added} 条直连域名` : '无需新增')
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '嗅探失败')
    } finally {
      setSniffing(false)
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden">
      <div className="flex items-center justify-between gap-2">
        <GlassTabs
          aria-label="设置分类"
          size="md"
          value={section}
          onValueChange={(v) => setSection(v as 'run' | 'prefs' | 'manage')}
          options={[
            { value: 'run', label: '运行' },
            { value: 'prefs', label: '偏好' },
            { value: 'manage', label: '路由与 DNS' },
          ]}
        />
        <GlassButtonGroup aria-label="应用控制" size="md">
          <GlassButtonGroupItem reveal="重启" onClick={() => void handleRestart(false)}>
            <RotateCw className="size-4" />
          </GlassButtonGroupItem>
          {!status.isAdmin && (
            <GlassButtonGroupItem reveal="管理员重启" onClick={() => void handleRestart(true)}>
              <ShieldAlert className="size-4" />
            </GlassButtonGroupItem>
          )}
        </GlassButtonGroup>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto pr-0.5">
        {section === 'run' && (
          <SpotlightGroup className="grid max-w-2xl grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div className="wing-spotlight-card flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">系统代理</span>
              <Switch
                label=""
                color="#0ea5e9"
                checked={status.proxy}
                disabled={status.proxyPending}
                onChange={(v) => void onToggleProxy(v)}
              />
            </div>
            <div className="wing-spotlight-card flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">全局路由</span>
              <Switch
                label=""
                color="#8b5cf6"
                checked={status.mode === 'Global'}
                onChange={(v) => void onToggleMode(v)}
              />
            </div>
            <div className="wing-spotlight-card flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">隧道连接 (TUN)</span>
              <Switch
                label=""
                color="#f59e0b"
                checked={status.tun}
                disabled={status.tunPending}
                onChange={(v) => void onToggleTun(v)}
              />
            </div>
            <div className="wing-spotlight-card flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">WebRTC 防泄露</span>
              <Switch
                label=""
                color="#10b981"
                checked={status.webrtc}
                onChange={(v) => void onToggleWebRTC(v)}
              />
            </div>
          </SpotlightGroup>
        )}

        {section === 'prefs' && (
          <div className="wing-panel flex max-w-2xl flex-col divide-y divide-[var(--surface-border)]">
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
              <span className="text-sm font-medium">HTTP 代理端口</span>
              <div className="flex items-center gap-2">
                <GlassInput
                  size="md"
                  type="number"
                  clearable={false}
                  value={portDraft}
                  onValueChange={setPortDraft}
                  placeholder="10808"
                  className="w-28"
                />
                <GlassButton
                  size="md"
                  material="tinted"
                  className="bg-[#007AFF] text-white"
                  onClick={() => void patchConfig({ proxyPort: portDraft.trim() || '10808' })}
                >
                  保存
                </GlassButton>
              </div>
            </div>

            <div className="flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">防 Bing CN 跳转</span>
              <Switch
                label=""
                checked={config.preventBingCNRedirect}
                onChange={(v) => void patchConfig({ preventBingCNRedirect: v })}
              />
            </div>

            <div className="flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">IPv6 优先</span>
              <Switch
                label=""
                checked={config.preferIPv6}
                onChange={(v) => void patchConfig({ preferIPv6: v })}
              />
            </div>

            <div className="flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">自动管理员重启</span>
              <Switch
                label=""
                checked={config.autoRestartAsAdmin}
                onChange={(v) => void patchConfig({ autoRestartAsAdmin: v })}
              />
            </div>

            <div className="flex items-center justify-between px-4 py-3.5">
              <span className="text-sm font-medium">开机自启动</span>
              <Switch
                label=""
                checked={config.startupEnabled}
                onChange={(v) => void patchConfig({ startupEnabled: v })}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
              <span className="text-sm font-medium">外观</span>
              <GlassTabs
                aria-label="外观主题"
                size="sm"
                value={config.themeMode || 'system'}
                onValueChange={(v) => void patchConfig({ themeMode: v as ThemeMode })}
                options={[
                  { value: 'system', label: '跟随系统' },
                  { value: 'dark', label: '深色' },
                  { value: 'light', label: '浅色' },
                ]}
              />
            </div>
          </div>
        )}

        {section === 'manage' && (
          <SpotlightGroup className="grid max-w-2xl grid-cols-1 gap-2.5 sm:grid-cols-3">
            <button
              type="button"
              onClick={onOpenRules}
              className="wing-spotlight-card flex flex-col items-start gap-3 p-4 text-left hover:bg-[var(--surface-panel-strong)]"
            >
              <Network className="size-5 text-sky-400" />
              <span className="text-sm font-semibold">规则分流</span>
            </button>
            <button
              type="button"
              disabled={sniffing}
              onClick={() => void handleSniff()}
              className="wing-spotlight-card flex flex-col items-start gap-3 p-4 text-left hover:bg-[var(--surface-panel-strong)] disabled:opacity-50"
            >
              <Radar className={`size-5 text-emerald-400 ${sniffing ? 'animate-spin' : ''}`} />
              <span className="text-sm font-semibold">{sniffing ? '嗅探中…' : '嗅探直连域名'}</span>
            </button>
            <button
              type="button"
              onClick={onOpenDNS}
              className="wing-spotlight-card flex flex-col items-start gap-3 p-4 text-left hover:bg-[var(--surface-panel-strong)]"
            >
              <Server className="size-5 text-violet-400" />
              <span className="text-sm font-semibold">DNS 规则</span>
            </button>
          </SpotlightGroup>
        )}
      </div>
    </div>
  )
}
