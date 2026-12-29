import {
  Activity,
  ArrowDown,
  ArrowUp,
  Download,
  Globe,
  HelpCircle,
  Server,
  Settings,
  Zap,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'

import { DashboardView } from '@/components/DashboardView'
import { HelpView } from '@/components/HelpView'
import {
  GlassBadge,
  GlassButton,
  GlassCard,
  GlassTabs,
  setGlassTempo,
} from '@/components/liquid-glass'
import { GlassToaster, toast } from '@/components/liquid-glass/glass-toast'
import { AuroraBackdrop, NumberTicker } from '@/components/MicroInteractions'
import {
  AddNodeDialog,
  AggregateGroupDialog,
  DNSDialog,
  EditSupplierDialog,
  ImportSubscriptionDialog,
  RulesDialog,
  ShareDialog,
} from '@/components/Modals'
import { NodesView } from '@/components/NodesView'
import { SettingsView } from '@/components/SettingsView'
import { SiteCheckView } from '@/components/SiteCheckView'
import {
  openEventStream,
  requestTauriRestart,
  syncTrayWithStatus,
  wingApi,
} from '@/lib/api'
import { DEFAULT_AUTO_SELECT_CONFIG, normalizeAutoSelectConfig } from '@/lib/autoSelect'
import {
  formatSpeed,
  logoPathForMode,
  presetFromStatus,
  protocolBadgeTone,
} from '@/lib/format'
import type {
  AggregateGroup,
  AppUpdateInfo,
  AutoSelectConfig,
  GlobalNodeInfo,
  MainTab,
  NetworkPreset,
  SiteTestTarget,
  SupplierInfo,
  SystemConfig,
  WingStatus,
} from '@/lib/types'

// Set snappy Emil Kowalski timings across all Liquid Glass controls.
setGlassTempo('quick')

const INITIAL_STATUS: WingStatus = {
  version: '1.0.8',
  isAdmin: false,
  proxy: false,
  proxyPending: false,
  mode: 'Rule',
  tun: false,
  tunPending: false,
  webrtc: true,
  speedIn: 0,
  speedOut: 0,
  connections: 0,
  activeNodeName: '',
  activeNodeType: '',
  activeNodeGroup: '',
  activeNodeFileName: '',
  activeNodeSource: '',
  warmPoolSize: 0,
}

const INITIAL_CONFIG: SystemConfig = {
  proxyPort: '10808',
  preventBingCNRedirect: false,
  preferIPv6: false,
  autoRestartAsAdmin: false,
  startupEnabled: false,
  themeMode: 'system',
}

export function App() {
  const [tab, setTab] = useState<MainTab>('nodes')
  const [status, setStatus] = useState<WingStatus>(INITIAL_STATUS)
  const [config, setConfig] = useState<SystemConfig>(INITIAL_CONFIG)
  const [nodes, setNodes] = useState<GlobalNodeInfo[]>([])
  const [suppliers, setSuppliers] = useState<SupplierInfo[]>([])
  const [aggregates, setAggregates] = useState<AggregateGroup[]>([])
  const [autoConfig, setAutoConfig] = useState<AutoSelectConfig>(DEFAULT_AUTO_SELECT_CONFIG)
  const [siteTargets, setSiteTargets] = useState<SiteTestTarget[]>([])
  const [updateInfo, setUpdateInfo] = useState<AppUpdateInfo | null>(null)
  const [systemPrefersLight, setSystemPrefersLight] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: light)').matches,
  )
  const [lastSwitchMeta, setLastSwitchMeta] = useState<{
    name: string
    elapsedMs: number
    warmHit: boolean
  } | null>(null)

  // Dialog states
  const [importOpen, setImportOpen] = useState(false)
  const [addNodeOpen, setAddNodeOpen] = useState(false)
  const [editingSupplier, setEditingSupplier] = useState<SupplierInfo | null>(null)
  const [aggDialogOpen, setAggDialogOpen] = useState(false)
  const [editingAggregate, setEditingAggregate] = useState<AggregateGroup | null>(null)
  const [rulesOpen, setRulesOpen] = useState(false)
  const [dnsOpen, setDnsOpen] = useState(false)
  const [shareState, setShareState] = useState<{ open: boolean; title: string; text: string }>({
    open: false,
    title: '',
    text: '',
  })

  const switchSeqRef = useRef(0)

  const preset: NetworkPreset = presetFromStatus(status.proxy, status.tun)
  const isLight =
    config.themeMode === 'light' || (config.themeMode === 'system' && systemPrefersLight)

  // Watch OS color scheme
  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: light)')
    const onChange = (e: MediaQueryListEvent) => setSystemPrefersLight(e.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  // Apply theme & mode attributes to <html> for Aurora Mesh & Liquid Glass tone
  useEffect(() => {
    const root = document.documentElement
    root.dataset.theme = isLight ? 'light' : 'dark'
    root.dataset.mode = preset
    root.classList.toggle('dark', !isLight)
  }, [isLight, preset])

  // Keep Rust native system tray icon & tooltip in sync
  useEffect(() => {
    void syncTrayWithStatus(status, isLight ? 'light' : 'dark')
  }, [status.proxy, status.tun, status.activeNodeName, status.activeNodeType, isLight])

  const loadAllNodeData = useCallback(async () => {
    try {
      const [nextNodes, nextSuppliers, nextAggregates] = await Promise.all([
        wingApi.getNodes(),
        wingApi.getSuppliers(),
        wingApi.getAggregateGroups(),
      ])
      setNodes(nextNodes)
      setSuppliers(nextSuppliers)
      setAggregates(nextAggregates)
    } catch {
      // retry on next trigger
    }
  }, [])

  const bootstrap = useCallback(async () => {
    try {
      const [st, cfg, autoRes, targets] = await Promise.all([
        wingApi.getStatus(),
        wingApi.getSystemConfig(),
        wingApi.getAutoSelectConfig(),
        wingApi.getSiteTargets(),
      ])
      setStatus((prev) => ({ ...prev, ...st }))
      setConfig(cfg)
      setAutoConfig(normalizeAutoSelectConfig(autoRes.config))
      setSiteTargets(targets)
      await loadAllNodeData()
    } catch {
      // core may still be warming up
    }
  }, [loadAllNodeData])

  // Initial load + SSE real-time push connection
  useEffect(() => {
    void bootstrap()
    wingApi
      .checkUpdate()
      .then((info) => {
        if (info.ok && info.available) setUpdateInfo(info)
      })
      .catch(() => {})

    let closeStream: (() => void) | null = null
    let disposed = false
    let reconnectTimer: number | null = null

    const connect = async () => {
      if (disposed) return
      try {
        closeStream = await openEventStream({
          onStatus: (next) => {
            setStatus((prev) => ({ ...prev, ...next }))
          },
          onSpeed: (spd) => {
            setStatus((prev) => ({
              ...prev,
              speedIn: spd.speedIn,
              speedOut: spd.speedOut,
              connections: spd.connections,
            }))
          },
          onNodeSwitched: (evt) => {
            setStatus((prev) => ({
              ...prev,
              activeNodeName: evt.name,
              activeNodeType: evt.type,
              activeNodeGroup: evt.group,
              activeNodeFileName: evt.fileName,
            }))
            setLastSwitchMeta({
              name: evt.name,
              elapsedMs: evt.elapsedMs,
              warmHit: evt.warmHit,
            })
          },
          onNodesChanged: () => {
            void loadAllNodeData()
          },
          onError: () => {
            closeStream?.()
            closeStream = null
            if (!disposed) {
              reconnectTimer = window.setTimeout(() => {
                void connect()
              }, 2000)
            }
          },
        })
      } catch {
        if (!disposed) {
          reconnectTimer = window.setTimeout(() => {
            void connect()
          }, 2000)
        }
      }
    }

    void connect()
    return () => {
      disposed = true
      closeStream?.()
      if (reconnectTimer) window.clearTimeout(reconnectTimer)
    }
  }, [bootstrap, loadAllNodeData])

  // Instant optimistic hot-swap node switch
  const handleSelectNode = useCallback(async (node: GlobalNodeInfo) => {
    const seq = ++switchSeqRef.current
    const started = performance.now()

    // Optimistic UI highlight in 0ms
    setStatus((prev) => ({
      ...prev,
      activeNodeName: node.name,
      activeNodeType: node.type,
      activeNodeGroup: node.group,
      activeNodeFileName: node.fileName,
    }))

    try {
      const res = await wingApi.switchNode(node)
      if (seq !== switchSeqRef.current) return
      if (!res.ok) {
        toast.error(res.msg || '切换失败')
        const real = await wingApi.getStatus().catch(() => null)
        if (real) setStatus((prev) => ({ ...prev, ...real }))
        return
      }
      if (res.superseded) return
      const elapsed =
        typeof res.elapsedMs === 'number' ? res.elapsedMs : Math.round(performance.now() - started)
      setLastSwitchMeta({
        name: node.name,
        elapsedMs: elapsed,
        warmHit: Boolean(res.warmHit),
      })
    } catch (e) {
      if (seq !== switchSeqRef.current) return
      toast.error(e instanceof Error ? e.message : '切换失败')
      const real = await wingApi.getStatus().catch(() => null)
      if (real) setStatus((prev) => ({ ...prev, ...real }))
    }
  }, [])

  const applyPreset = useCallback(
    async (target: NetworkPreset) => {
      const wantProxy = target === 'proxy' || target === 'proxy_tun'
      const wantTun = target === 'tun' || target === 'proxy_tun'

      if (wantTun && !status.tun && !status.isAdmin) {
        if (config.autoRestartAsAdmin) {
          const ok = await requestTauriRestart(true)
          if (ok) return
        }
      }

      try {
        if (status.proxy !== wantProxy) {
          const r = await wingApi.action('proxy', wantProxy)
          if (!r.ok && r.msg) toast.error(r.msg)
        }
        if (status.tun !== wantTun) {
          const r = await wingApi.action('tun', wantTun)
          if (!r.ok) {
            if (r.requiresAdmin) {
              toast.warning(r.msg || '开启 TUN 需要管理员权限', {
                action: {
                  label: '管理员重启',
                  onAction: async () => {
                    const handled = await requestTauriRestart(true)
                    if (!handled) await wingApi.restartAdmin()
                  },
                },
              })
            } else if (r.msg) {
              toast.error(r.msg)
            }
          }
        }
      } catch (e) {
        toast.error(e instanceof Error ? e.message : '切换模式失败')
      }
    },
    [status.proxy, status.tun, status.isAdmin, config.autoRestartAsAdmin],
  )

  const handleToggleProxy = useCallback(async (enabled: boolean) => {
    const r = await wingApi.action('proxy', enabled)
    if (!r.ok && r.msg) toast.error(r.msg)
  }, [])

  const handleToggleTun = useCallback(async (enabled: boolean) => {
    const r = await wingApi.action('tun', enabled)
    if (!r.ok) {
      if (r.requiresAdmin) {
        toast.warning(r.msg || '需要管理员权限', {
          action: {
            label: '管理员重启',
            onAction: async () => {
              const handled = await requestTauriRestart(true)
              if (!handled) await wingApi.restartAdmin()
            },
          },
        })
      } else if (r.msg) {
        toast.error(r.msg)
      }
    }
  }, [])

  const handleToggleMode = useCallback(async (global: boolean) => {
    await wingApi.action('mode', global)
  }, [])

  const handleToggleWebRTC = useCallback(async (enabled: boolean) => {
    const r = await wingApi.action('webrtc', enabled)
    if (r.ok) toast.success(enabled ? 'WebRTC 防泄露已开启' : 'WebRTC 防泄露已关闭')
  }, [])

  const updateNodeLatency = useCallback((fileName: string, subIndex: number, latency: number) => {
    setNodes((prev) =>
      prev.map((n) => (n.fileName === fileName && n.subIndex === subIndex ? { ...n, latency } : n)),
    )
  }, [])

  const updateNodeSpeed = useCallback((fileName: string, subIndex: number, speed: number) => {
    setNodes((prev) =>
      prev.map((n) => (n.fileName === fileName && n.subIndex === subIndex ? { ...n, speed } : n)),
    )
  }, [])

  const saveAutoConfig = useCallback(async (next: AutoSelectConfig) => {
    setAutoConfig(next)
    const res = await wingApi.saveAutoSelectConfig(next)
    if (!res.ok) toast.error(res.msg || '保存失败')
  }, [])

  const activeNodeRecord = useMemo(
    () =>
      nodes.find(
        (n) => n.name === status.activeNodeName && n.fileName === status.activeNodeFileName,
      ),
    [nodes, status.activeNodeName, status.activeNodeFileName],
  )

  const modeLogo = logoPathForMode(preset, isLight)

  return (
    <div className="relative isolate flex h-dvh w-full flex-col overflow-hidden">
      <AuroraBackdrop />

      <div className="relative z-10 grid h-full min-h-0 grid-rows-[auto_auto_minmax(0,1fr)] gap-3 p-3.5 sm:p-4">
        {/* Top Bar (40px row) */}
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <img src={modeLogo} alt="wing" className="size-7 rounded-lg object-contain" />
            <span className="text-base font-semibold tracking-tight">wing</span>
            <GlassBadge tint={0.35}>{status.version || '1.0.8'}</GlassBadge>
          </div>

          <GlassTabs
            aria-label="主导航"
            size="md"
            value={tab}
            onValueChange={(v) => setTab(v as MainTab)}
            options={[
              { value: 'nodes', label: '节点', icon: <Server className="size-3.5" /> },
              { value: 'dashboard', label: '看板', icon: <Activity className="size-3.5" /> },
              { value: 'sitecheck', label: '网站', icon: <Globe className="size-3.5" /> },
              { value: 'settings', label: '设置', icon: <Settings className="size-3.5" /> },
              { value: 'help', label: '帮助', icon: <HelpCircle className="size-3.5" /> },
            ]}
          />

          <div className="flex items-center gap-2">
            <div className="wing-tabular flex items-center gap-3 rounded-full border border-[var(--surface-border)] bg-[var(--surface-panel)] px-3.5 py-2 font-mono text-xs">
              <span className="inline-flex items-center gap-1 text-emerald-400">
                <ArrowUp className="size-3" />
                <NumberTicker value={status.speedOut} format={formatSpeed} />
              </span>
              <span className="inline-flex items-center gap-1 text-sky-400">
                <ArrowDown className="size-3" />
                <NumberTicker value={status.speedIn} format={formatSpeed} />
              </span>
            </div>

            {updateInfo?.available && (
              <GlassButton
                size="md"
                material="tinted"
                className="bg-emerald-600 text-white"
                icon={<Download className="size-3.5" />}
                iconPosition="start"
                onClick={async () => {
                  const res = updateInfo.canSelfUpdate
                    ? await wingApi.installUpdate()
                    : await wingApi.openUpdate(updateInfo.downloadUrl)
                  if (!res.ok) toast.error(res.msg || '更新失败')
                  else toast.success('已启动更新')
                }}
              >
                {updateInfo.latestVersion}
              </GlassButton>
            )}
          </div>
        </header>

        {/* Compact Liquid Glass Hero Connection Card over Aurora Mesh */}
        <GlassCard
          live
          tint={isLight ? 0.66 : 0.45}
          blur={6}
          className="rounded-2xl px-4 py-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-3">
              <div className="grid size-10 shrink-0 place-items-center rounded-xl border border-white/15 bg-white/10">
                <img src={modeLogo} alt="" className="size-6 object-contain" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="truncate text-sm font-semibold">
                    {status.activeNodeName || '未选择节点'}
                  </span>
                  {status.activeNodeType && (
                    <span
                      className={`shrink-0 rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase ${protocolBadgeTone(status.activeNodeType)}`}
                    >
                      {status.activeNodeType}
                    </span>
                  )}
                  {lastSwitchMeta && lastSwitchMeta.name === status.activeNodeName && (
                    <span className="wing-tabular inline-flex shrink-0 items-center gap-0.5 rounded-md bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-400">
                      {lastSwitchMeta.warmHit && <Zap className="size-2.5" />}
                      {lastSwitchMeta.elapsedMs}ms
                    </span>
                  )}
                </div>
                <div className="mt-0.5 flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
                  <span className="truncate">
                    {activeNodeRecord?.group || status.activeNodeGroup || '直连'}
                  </span>
                  <span>·</span>
                  <span>{status.mode === 'Global' ? '全局' : '规则'}</span>
                  {activeNodeRecord && activeNodeRecord.latency > 0 && (
                    <>
                      <span>·</span>
                      <span className="wing-tabular font-mono text-emerald-400">
                        {activeNodeRecord.latency} ms
                      </span>
                    </>
                  )}
                </div>
              </div>
            </div>

            <GlassTabs
              aria-label="代理模式"
              size="md"
              value={preset}
              onValueChange={(v) => void applyPreset(v as NetworkPreset)}
              options={[
                { value: 'direct', label: '直连' },
                { value: 'proxy', label: '代理' },
                { value: 'tun', label: 'TUN' },
                { value: 'proxy_tun', label: '代理+TUN' },
              ]}
            />
          </div>
        </GlassCard>

        {/* Main Workspace Panel */}
        <main className="flex min-h-0 flex-col overflow-hidden">
          {tab === 'nodes' && (
            <NodesView
              status={status}
              nodes={nodes}
              suppliers={suppliers}
              aggregates={aggregates}
              autoConfig={autoConfig}
              siteTargets={siteTargets}
              lastSwitchMeta={lastSwitchMeta}
              onSelectNode={handleSelectNode}
              onNodesChanged={loadAllNodeData}
              onUpdateNodeLatency={updateNodeLatency}
              onUpdateNodeSpeed={updateNodeSpeed}
              onSaveAutoConfig={saveAutoConfig}
              onOpenImport={() => setImportOpen(true)}
              onOpenAddNode={() => setAddNodeOpen(true)}
              onOpenEditSupplier={(s) => setEditingSupplier(s)}
              onOpenAggregateEditor={(g) => {
                setEditingAggregate(g)
                setAggDialogOpen(true)
              }}
              onShare={(title, text) => setShareState({ open: true, title, text })}
            />
          )}

          {tab === 'dashboard' && <DashboardView status={status} />}

          {tab === 'sitecheck' && <SiteCheckView status={status} />}

          {tab === 'settings' && (
            <SettingsView
              status={status}
              config={config}
              onConfigChange={setConfig}
              onToggleProxy={handleToggleProxy}
              onToggleTun={handleToggleTun}
              onToggleMode={handleToggleMode}
              onToggleWebRTC={handleToggleWebRTC}
              onOpenRules={() => setRulesOpen(true)}
              onOpenDNS={() => setDnsOpen(true)}
            />
          )}

          {tab === 'help' && <HelpView status={status} config={config} />}
        </main>
      </div>

      {/* Dialogs */}
      <ImportSubscriptionDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={loadAllNodeData}
      />
      <AddNodeDialog
        open={addNodeOpen}
        onOpenChange={setAddNodeOpen}
        onAdded={loadAllNodeData}
      />
      <EditSupplierDialog
        supplier={editingSupplier}
        open={editingSupplier !== null}
        onOpenChange={(open) => !open && setEditingSupplier(null)}
        onSaved={loadAllNodeData}
      />
      <AggregateGroupDialog
        open={aggDialogOpen}
        editingGroup={editingAggregate}
        onOpenChange={setAggDialogOpen}
        onSaved={loadAllNodeData}
      />
      <RulesDialog open={rulesOpen} onOpenChange={setRulesOpen} />
      <DNSDialog open={dnsOpen} onOpenChange={setDnsOpen} />
      <ShareDialog
        open={shareState.open}
        title={shareState.title}
        text={shareState.text}
        onOpenChange={(open) => setShareState((prev) => ({ ...prev, open }))}
      />

      <GlassToaster side="bottom" align="end" gather={false} aria-label="通知" />
    </div>
  )
}

export default App
