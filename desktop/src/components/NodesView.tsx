import {
  Activity,
  Check,
  Edit3,
  Gauge,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Share2,
  Sparkles,
  Trash2,
  Zap,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'

import {
  GlassActionButton,
  GlassButton,
  GlassButtonGroup,
  GlassButtonGroupItem,
  GlassButtonGroupSeparator,
  GlassTabs,
} from '@/components/liquid-glass'
import { Checkbox } from '@/components/liquid-glass/controls/Checkbox'
import { Switch } from '@/components/liquid-glass/controls/Switch'
import {
  createConfirm,
  GlassDialog,
  GlassDialogClose,
  GlassDialogContent,
  GlassDialogDescription,
  GlassDialogFooter,
  GlassDialogTitle,
} from '@/components/liquid-glass/glass-dialog'
import {
  GlassDropdownMenu,
  GlassDropdownMenuContent,
  GlassDropdownMenuItem,
  GlassDropdownMenuSeparator,
  GlassDropdownMenuTrigger,
} from '@/components/liquid-glass/glass-dropdown-menu'
import { GlassInput } from '@/components/liquid-glass/glass-input'
import { GlassSelect } from '@/components/liquid-glass/glass-select'
import { toast } from '@/components/liquid-glass/glass-toast'
import { SpotlightGroup } from '@/components/MicroInteractions'
import { wingApi } from '@/lib/api'
import {
  AUTO_RULE_LABELS,
  filterAutoSelectCandidates,
  makeAutoRule,
} from '@/lib/autoSelect'
import { formatBytes, formatLatency, formatSpeed, protocolBadgeTone } from '@/lib/format'
import type {
  AggregateGroup,
  AutoSelectConfig,
  AutoSelectRuleType,
  GlobalNodeInfo,
  NodeSourceMode,
  SiteTestTarget,
  SupplierInfo,
  WingStatus,
} from '@/lib/types'

const CUSTOM_NODES_FILE = 'custom_nodes.yml'

export function NodesView({
  status,
  nodes,
  suppliers,
  aggregates,
  autoConfig,
  siteTargets,
  lastSwitchMeta,
  onSelectNode,
  onNodesChanged,
  onUpdateNodeLatency,
  onUpdateNodeSpeed,
  onSaveAutoConfig,
  onOpenImport,
  onOpenAddNode,
  onOpenEditSupplier,
  onOpenAggregateEditor,
  onShare,
}: {
  status: WingStatus
  nodes: GlobalNodeInfo[]
  suppliers: SupplierInfo[]
  aggregates: AggregateGroup[]
  autoConfig: AutoSelectConfig
  siteTargets: SiteTestTarget[]
  lastSwitchMeta: { name: string; elapsedMs: number; warmHit: boolean } | null
  onSelectNode: (node: GlobalNodeInfo) => Promise<void>
  onNodesChanged: () => Promise<void>
  onUpdateNodeLatency: (fileName: string, subIndex: number, latency: number) => void
  onUpdateNodeSpeed: (fileName: string, subIndex: number, speed: number) => void
  onSaveAutoConfig: (next: AutoSelectConfig) => Promise<void>
  onOpenImport: () => void
  onOpenAddNode: () => void
  onOpenEditSupplier: (s: SupplierInfo) => void
  onOpenAggregateEditor: (g: AggregateGroup | null) => void
  onShare: (title: string, text: string) => void
}) {
  const [sourceMode, setSourceMode] = useState<NodeSourceMode>('subscription')
  const [selectedFile, setSelectedFile] = useState<string>('')
  const [search, setSearch] = useState('')
  const [ignoreTimeout, setIgnoreTimeout] = useState(false)
  const [testingKey, setTestingKey] = useState<string | null>(null)
  const [speedTestingKey, setSpeedTestingKey] = useState<string | null>(null)
  const [updatingAllSubs, setUpdatingAllSubs] = useState(false)
  const [updatingFile, setUpdatingFile] = useState<string | null>(null)
  const [newRuleType, setNewRuleType] = useState<string | null>('exclude_keyword')
  const [newRuleValue, setNewRuleValue] = useState('')
  const [confirmTitle, setConfirmTitle] = useState('')
  const [confirmDesc, setConfirmDesc] = useState('')
  const [confirmActionLabel, setConfirmActionLabel] = useState('删除')
  const [askConfirm] = useState(() => createConfirm())
  const prewarmedRef = useRef<Set<string>>(new Set())

  // Keep selectedFile valid when switching source modes or refreshing groups
  useEffect(() => {
    if (sourceMode === 'subscription') {
      if (suppliers.length === 0) {
        setSelectedFile('')
        return
      }
      if (!suppliers.some((s) => s.fileName === selectedFile)) {
        const active = suppliers.find((s) => s.fileName === status.activeNodeFileName)
        setSelectedFile(active?.fileName || suppliers[0].fileName)
      }
    } else if (sourceMode === 'aggregate') {
      if (aggregates.length === 0) {
        setSelectedFile('')
        return
      }
      if (!aggregates.some((g) => g.fileName === selectedFile)) {
        const active = aggregates.find((g) => g.fileName === status.activeNodeFileName)
        setSelectedFile(active?.fileName || aggregates[0].fileName)
      }
    } else if (sourceMode === 'custom') {
      setSelectedFile(CUSTOM_NODES_FILE)
    }
  }, [sourceMode, suppliers, aggregates, selectedFile, status.activeNodeFileName])

  // Prewarm top nodes of the currently opened group in the background for sub-ms switching
  useEffect(() => {
    if (!selectedFile || prewarmedRef.current.has(selectedFile)) return
    prewarmedRef.current.add(selectedFile)
    wingApi.prewarmNodes(selectedFile).catch(() => {})
  }, [selectedFile])

  const countsByFile = useMemo(() => {
    const map = new Map<string, number>()
    for (const n of nodes) {
      map.set(n.fileName, (map.get(n.fileName) || 0) + 1)
    }
    return map
  }, [nodes])

  const autoCandidates = useMemo(
    () => filterAutoSelectCandidates(nodes, autoConfig),
    [nodes, autoConfig],
  )

  const visibleNodes = useMemo(() => {
    let list: GlobalNodeInfo[] = []
    if (sourceMode === 'auto_nodes') {
      list = autoCandidates
    } else if (sourceMode === 'custom') {
      list = nodes.filter((n) => n.fileName === CUSTOM_NODES_FILE)
    } else if (selectedFile) {
      list = nodes.filter((n) => n.fileName === selectedFile)
    }

    if (ignoreTimeout) {
      list = list.filter((n) => n.latency >= 0)
    }

    const q = search.trim().toLowerCase()
    if (q) {
      list = list.filter(
        (n) =>
          n.name.toLowerCase().includes(q) ||
          n.type.toLowerCase().includes(q) ||
          n.group.toLowerCase().includes(q),
      )
    }
    return list
  }, [nodes, sourceMode, selectedFile, ignoreTimeout, search, autoCandidates])

  const confirmDelete = async (title: string, desc: string, actionLabel = '删除') => {
    setConfirmTitle(title)
    setConfirmDesc(desc)
    setConfirmActionLabel(actionLabel)
    return await askConfirm()
  }

  const handleTestAll = async () => {
    await wingApi.testAll()
    await onNodesChanged()
  }

  const handleTestSingle = async (node: GlobalNodeInfo) => {
    const key = `${node.fileName}:${node.subIndex}`
    setTestingKey(key)
    try {
      const res = await wingApi.testSingle(node)
      onUpdateNodeLatency(node.fileName, node.subIndex, res.latency)
    } catch {
      onUpdateNodeLatency(node.fileName, node.subIndex, -1)
    } finally {
      setTestingKey(null)
    }
  }

  const handleSpeedTest = async (node: GlobalNodeInfo) => {
    const key = `${node.fileName}:${node.subIndex}`
    setSpeedTestingKey(key)
    const id = toast.loading(`测速 · ${node.name}`)
    try {
      const res = await wingApi.speedtest(node)
      if (!res.ok) {
        toast.update(id, { type: 'error', title: res.error || '带宽测速失败', duration: 4000 })
        return
      }
      const speed = res.speed || 0
      onUpdateNodeSpeed(node.fileName, node.subIndex, speed)
      toast.update(id, { type: 'success', title: `${node.name} · ${formatSpeed(speed)}`, duration: 3500 })
    } catch (e) {
      toast.update(id, {
        type: 'error',
        title: e instanceof Error ? e.message : '带宽测速失败',
        duration: 4000,
      })
    } finally {
      setSpeedTestingKey(null)
    }
  }

  const handleShareNode = async (node: GlobalNodeInfo) => {
    try {
      const res = await wingApi.getNodeLink(node)
      if (!res.ok || !res.link) {
        toast.error(res.msg || '无法导出链接')
        return
      }
      onShare(node.name, res.link)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '无法导出链接')
    }
  }

  const handleDeleteNode = async (node: GlobalNodeInfo) => {
    if (!(await confirmDelete(`删除节点 “${node.name}”？`, '删除后无法恢复。'))) return
    try {
      const res = await wingApi.deleteNode(node)
      if (!res.ok) {
        toast.error(res.msg || '删除失败')
        return
      }
      toast.success('已删除')
      await onNodesChanged()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '删除失败')
    }
  }

  const handleUpdateSupplier = async (s: SupplierInfo) => {
    setUpdatingFile(s.fileName)
    try {
      const res = await wingApi.updateSupplier(s.fileName)
      if (!res.ok) {
        toast.error(res.msg || '更新失败')
        return
      }
      toast.success(res.msg || '已更新')
      prewarmedRef.current.delete(s.fileName)
      await onNodesChanged()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '更新失败')
    } finally {
      setUpdatingFile(null)
    }
  }

  const handleUpdateAllSuppliers = async () => {
    if (suppliers.length === 0) return
    setUpdatingAllSubs(true)
    let updated = 0
    for (const s of suppliers) {
      try {
        const res = await wingApi.updateSupplier(s.fileName)
        if (res.ok) updated++
      } catch {
        // continue
      }
    }
    setUpdatingAllSubs(false)
    prewarmedRef.current.clear()
    await onNodesChanged()
    toast.success(`已更新 ${updated}/${suppliers.length} 个订阅`)
  }

  const handleShareSupplier = async (s: SupplierInfo) => {
    try {
      const res = await wingApi.getSupplierUrl(s.fileName)
      if (!res.ok || !res.url) {
        toast.error('无法读取订阅链接')
        return
      }
      onShare(s.name, res.url)
    } catch {
      toast.error('无法读取订阅链接')
    }
  }

  const handleDeleteSupplier = async (s: SupplierInfo) => {
    if (!(await confirmDelete(`删除订阅 “${s.name}”？`, '组内节点将一并移除。'))) return
    try {
      await wingApi.deleteSupplier(s.fileName)
      toast.success('订阅已删除')
      await onNodesChanged()
    } catch {
      toast.error('删除失败')
    }
  }

  const handleDeleteAggregate = async (g: AggregateGroup) => {
    if (!(await confirmDelete(`删除聚合组 “${g.name}”？`, '不影响原订阅节点。'))) return
    try {
      await wingApi.deleteAggregateGroup(g.fileName)
      toast.success('聚合组已删除')
      await onNodesChanged()
    } catch {
      toast.error('删除失败')
    }
  }

  const runAutoSelectNow = async () => {
    if (autoCandidates.length === 0) {
      toast.warning('无匹配节点')
      return
    }
    const best = autoCandidates[0]
    await onSelectNode(best)
    toast.success(`已选 · ${best.name}`)
  }

  const addAutoRule = async () => {
    if (!newRuleValue.trim() || !newRuleType) return
    const rule = makeAutoRule(newRuleType as AutoSelectRuleType, newRuleValue)
    await onSaveAutoConfig({ ...autoConfig, rules: [rule, ...autoConfig.rules] })
    setNewRuleValue('')
  }

  const sourceTabOptions = useMemo(() => {
    const base = [
      { value: 'subscription', label: '订阅组' },
      { value: 'aggregate', label: '聚合组' },
      { value: 'custom', label: '自定义' },
      { value: 'auto', label: '自动选择' },
    ]
    if (autoConfig.enabled) {
      base.push({ value: 'auto_nodes', label: '自动节点' })
    }
    return base
  }, [autoConfig.enabled])

  const showSidebar = sourceMode === 'subscription' || sourceMode === 'aggregate'

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden">
      {/* Row 1: Source tabs + primary toolbar (uniform 40px `md` row) */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <GlassTabs
          aria-label="节点来源"
          size="md"
          value={sourceMode}
          onValueChange={(v) => setSourceMode(v as NodeSourceMode)}
          options={sourceTabOptions}
        />

        <div className="flex flex-wrap items-center gap-2">
          {sourceMode !== 'auto' && (
            <GlassInput
              size="md"
              value={search}
              onValueChange={setSearch}
              placeholder="搜索节点"
              clearLabel="清除"
              className="w-44 sm:w-52"
            />
          )}

          <GlassButtonGroup aria-label="节点工具" size="md">
            {sourceMode !== 'auto' && (
              <GlassButtonGroupItem
                aria-pressed={ignoreTimeout}
                onClick={() => setIgnoreTimeout((v) => !v)}
                className={ignoreTimeout ? 'text-sky-400' : ''}
              >
                {ignoreTimeout ? '已隐藏超时' : '忽略超时'}
              </GlassButtonGroupItem>
            )}
            {sourceMode === 'subscription' && (
              <>
                <GlassButtonGroupSeparator />
                <GlassButtonGroupItem
                  reveal="更新全部"
                  disabled={updatingAllSubs || suppliers.length === 0}
                  onClick={() => void handleUpdateAllSuppliers()}
                >
                  <RefreshCw className={`size-4 ${updatingAllSubs ? 'animate-spin' : ''}`} />
                </GlassButtonGroupItem>
                <GlassButtonGroupItem reveal="导入订阅" onClick={onOpenImport}>
                  <Plus className="size-4" />
                </GlassButtonGroupItem>
              </>
            )}
            {sourceMode === 'aggregate' && (
              <>
                <GlassButtonGroupSeparator />
                <GlassButtonGroupItem reveal="新建聚合组" onClick={() => onOpenAggregateEditor(null)}>
                  <Plus className="size-4" />
                </GlassButtonGroupItem>
              </>
            )}
            {sourceMode === 'custom' && (
              <>
                <GlassButtonGroupSeparator />
                <GlassButtonGroupItem reveal="添加节点" onClick={onOpenAddNode}>
                  <Plus className="size-4" />
                </GlassButtonGroupItem>
              </>
            )}
          </GlassButtonGroup>

          {sourceMode !== 'auto' && (
            <GlassActionButton
              size="md"
              material="tinted"
              className="bg-[#007AFF] text-white"
              pendingLabel="测速中"
              successLabel="完成"
              errorLabel="重试"
              resetAfter={2000}
              onAction={handleTestAll}
            >
              延迟测速
            </GlassActionButton>
          )}
        </div>
      </div>

      {/* Main Content Area */}
      {sourceMode === 'auto' ? (
        <div className="min-h-0 flex-1 overflow-y-auto pr-0.5">
          <div className="flex max-w-3xl flex-col gap-3">
            <div className="wing-panel flex items-center justify-between gap-3 p-4">
              <Switch
                label="自动选优"
                checked={autoConfig.enabled}
                onChange={(checked) => void onSaveAutoConfig({ ...autoConfig, enabled: checked })}
              />
              <GlassButton
                size="md"
                material="tinted"
                className="bg-[#007AFF] text-white"
                icon={<Sparkles className="size-4" />}
                iconPosition="start"
                onClick={() => void runAutoSelectNow()}
              >
                立即选优 ({autoCandidates.length})
              </GlassButton>
            </div>

            {autoConfig.enabled && (
              <>
                <div className="wing-panel flex flex-col gap-3 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[var(--ink-secondary)]">候选范围</span>
                    <GlassTabs
                      aria-label="候选范围"
                      size="sm"
                      value={autoConfig.scope}
                      onValueChange={(v) =>
                        void onSaveAutoConfig({
                          ...autoConfig,
                          scope: v as AutoSelectConfig['scope'],
                        })
                      }
                      options={[
                        { value: 'all', label: '全部' },
                        { value: 'subscription', label: '订阅组' },
                        { value: 'aggregate', label: '聚合组' },
                      ]}
                    />
                  </div>

                  {autoConfig.scope === 'subscription' && (
                    <div className="flex flex-wrap gap-2">
                      {suppliers.map((s) => {
                        const checked = autoConfig.subscriptionFiles.includes(s.fileName)
                        return (
                          <div
                            key={s.fileName}
                            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-panel-strong)] px-3 py-1.5"
                          >
                            <Checkbox
                              size="sm"
                              label={s.name}
                              checked={checked}
                              onChange={(v) => {
                                const next = v
                                  ? [...autoConfig.subscriptionFiles, s.fileName]
                                  : autoConfig.subscriptionFiles.filter((f) => f !== s.fileName)
                                void onSaveAutoConfig({ ...autoConfig, subscriptionFiles: next })
                              }}
                            />
                          </div>
                        )
                      })}
                    </div>
                  )}

                  {autoConfig.scope === 'aggregate' && (
                    <div className="flex flex-wrap gap-2">
                      {aggregates.map((g) => {
                        const checked = autoConfig.aggregateFiles.includes(g.fileName)
                        return (
                          <div
                            key={g.fileName}
                            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-panel-strong)] px-3 py-1.5"
                          >
                            <Checkbox
                              size="sm"
                              label={g.name}
                              checked={checked}
                              onChange={(v) => {
                                const next = v
                                  ? [...autoConfig.aggregateFiles, g.fileName]
                                  : autoConfig.aggregateFiles.filter((f) => f !== g.fileName)
                                void onSaveAutoConfig({ ...autoConfig, aggregateFiles: next })
                              }}
                            />
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>

                <div className="wing-panel flex flex-col gap-3 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[var(--ink-secondary)]">网站可用性</span>
                    <GlassTabs
                      aria-label="网站要求"
                      size="sm"
                      value={autoConfig.siteMode}
                      onValueChange={(v) =>
                        void onSaveAutoConfig({
                          ...autoConfig,
                          siteMode: v as AutoSelectConfig['siteMode'],
                        })
                      }
                      options={[
                        { value: 'none', label: '不要求' },
                        { value: 'any', label: '任一可用' },
                        { value: 'all', label: '全部可用' },
                      ]}
                    />
                  </div>
                  {autoConfig.siteMode !== 'none' && (
                    <div className="flex flex-wrap gap-2">
                      {siteTargets.map((t) => {
                        const checked = autoConfig.siteIds.includes(t.id)
                        return (
                          <div
                            key={t.id}
                            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-panel-strong)] px-3 py-1.5"
                          >
                            <Checkbox
                              size="sm"
                              label={t.name}
                              checked={checked}
                              onChange={(v) => {
                                const next = v
                                  ? [...autoConfig.siteIds, t.id]
                                  : autoConfig.siteIds.filter((id) => id !== t.id)
                                void onSaveAutoConfig({ ...autoConfig, siteIds: next })
                              }}
                            />
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>

                <div className="wing-panel flex flex-col gap-3 p-4">
                  <span className="text-xs font-semibold text-[var(--ink-secondary)]">筛选规则</span>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-[auto_1fr_auto] sm:items-end">
                    <GlassSelect
                      label="类型"
                      placeholder="类型"
                      className="w-36"
                      value={newRuleType}
                      onValueChange={setNewRuleType}
                      options={Object.entries(AUTO_RULE_LABELS).map(([value, label]) => ({
                        value,
                        label,
                      }))}
                    />
                    <input
                      value={newRuleValue}
                      onChange={(e) => setNewRuleValue(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && void addAutoRule()}
                      placeholder="日本,新加坡"
                      className="wing-input h-12 px-3 text-sm"
                    />
                    <GlassButton size="lg" onClick={() => void addAutoRule()}>
                      添加
                    </GlassButton>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {autoConfig.rules.map((r) => (
                      <span
                        key={r.id}
                        className="inline-flex items-center gap-2 rounded-full border border-[var(--surface-border)] bg-[var(--surface-panel-strong)] px-3 py-1 text-xs"
                      >
                        <span className="text-[var(--ink-secondary)]">
                          {AUTO_RULE_LABELS[r.type] || r.type}
                        </span>
                        <span className="font-medium">{r.value}</span>
                        <button
                          type="button"
                          aria-label="删除规则"
                          onClick={() =>
                            void onSaveAutoConfig({
                              ...autoConfig,
                              rules: autoConfig.rules.filter((x) => x.id !== r.id),
                              discardedRules: [r, ...autoConfig.discardedRules.slice(0, 19)],
                            })
                          }
                          className="text-[var(--ink-muted)] hover:text-rose-400"
                        >
                          <Trash2 className="size-3" />
                        </button>
                      </span>
                    ))}
                    {autoConfig.rules.length === 0 && (
                      <span className="text-xs text-[var(--ink-muted)]">暂无规则</span>
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      ) : (
        <div
          className={`grid min-h-0 flex-1 gap-3 ${
            showSidebar ? 'grid-cols-[248px_minmax(0,1fr)]' : 'grid-cols-1'
          }`}
        >
          {/* Left Group Sidebar (plain panel per liquid-glass layout rules) */}
          {showSidebar && (
            <aside className="wing-panel flex min-h-0 flex-col gap-1.5 overflow-y-auto p-2.5">
              {sourceMode === 'subscription' &&
                (suppliers.length === 0 ? (
                  <div className="flex flex-1 flex-col items-center justify-center gap-3 py-10 text-xs text-[var(--ink-muted)]">
                    <span>暂无订阅</span>
                    <GlassButton size="sm" onClick={onOpenImport}>
                      导入订阅
                    </GlassButton>
                  </div>
                ) : (
                  suppliers.map((s) => {
                    const selected = selectedFile === s.fileName
                    const count = countsByFile.get(s.fileName) || 0
                    const traffic = s.traffic
                    const pct =
                      traffic && traffic.total > 0
                        ? Math.min(100, Math.round((traffic.used / traffic.total) * 100))
                        : null
                    return (
                      <div
                        key={s.fileName}
                        onClick={() => setSelectedFile(s.fileName)}
                        className={`group flex cursor-pointer flex-col gap-1.5 rounded-xl border px-3 py-2.5 transition-colors ${
                          selected
                            ? 'border-sky-400/40 bg-sky-500/12'
                            : 'border-transparent hover:border-[var(--surface-border)] hover:bg-white/[0.04]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="truncate text-xs font-semibold">{s.name}</span>
                          <div
                            className="flex shrink-0 items-center gap-1"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <span className="wing-tabular rounded-full bg-white/8 px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-secondary)]">
                              {count}
                            </span>
                            <GlassDropdownMenu>
                              <GlassDropdownMenuTrigger
                                aria-label={`${s.name} 操作`}
                                className="grid size-6 place-items-center rounded-md text-[var(--ink-muted)] hover:bg-white/10 hover:text-[var(--ink-primary)]"
                              >
                                <MoreHorizontal className="size-3.5" />
                              </GlassDropdownMenuTrigger>
                              <GlassDropdownMenuContent>
                                <GlassDropdownMenuItem onSelect={() => void handleUpdateSupplier(s)}>
                                  <RefreshCw
                                    className={`size-3.5 ${updatingFile === s.fileName ? 'animate-spin' : ''}`}
                                  />
                                  刷新
                                </GlassDropdownMenuItem>
                                <GlassDropdownMenuItem onSelect={() => onOpenEditSupplier(s)}>
                                  <Edit3 className="size-3.5" />
                                  编辑
                                </GlassDropdownMenuItem>
                                <GlassDropdownMenuItem onSelect={() => void handleShareSupplier(s)}>
                                  <Share2 className="size-3.5" />
                                  分享
                                </GlassDropdownMenuItem>
                                <GlassDropdownMenuSeparator />
                                <GlassDropdownMenuItem
                                  destructive
                                  onSelect={() => void handleDeleteSupplier(s)}
                                >
                                  <Trash2 className="size-3.5" />
                                  删除
                                </GlassDropdownMenuItem>
                              </GlassDropdownMenuContent>
                            </GlassDropdownMenu>
                          </div>
                        </div>

                        {pct !== null && traffic && (
                          <div className="flex flex-col gap-1">
                            <div className="h-1 w-full overflow-hidden rounded-full bg-white/10">
                              <div
                                className="h-full rounded-full bg-sky-400/80 transition-all"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                            <div className="wing-tabular flex justify-between font-mono text-[10px] text-[var(--ink-muted)]">
                              <span>{formatBytes(traffic.used)}</span>
                              <span>{formatBytes(traffic.total)}</span>
                            </div>
                          </div>
                        )}
                      </div>
                    )
                  })
                ))}

              {sourceMode === 'aggregate' &&
                (aggregates.length === 0 ? (
                  <div className="flex flex-1 flex-col items-center justify-center gap-3 py-10 text-xs text-[var(--ink-muted)]">
                    <span>暂无聚合组</span>
                    <GlassButton size="sm" onClick={() => onOpenAggregateEditor(null)}>
                      新建聚合组
                    </GlassButton>
                  </div>
                ) : (
                  aggregates.map((g) => {
                    const selected = selectedFile === g.fileName
                    const count = countsByFile.get(g.fileName) || 0
                    return (
                      <div
                        key={g.fileName}
                        onClick={() => setSelectedFile(g.fileName)}
                        className={`flex cursor-pointer items-center justify-between gap-2 rounded-xl border px-3 py-2.5 transition-colors ${
                          selected
                            ? 'border-violet-400/40 bg-violet-500/12'
                            : 'border-transparent hover:border-[var(--surface-border)] hover:bg-white/[0.04]'
                        }`}
                      >
                        <span className="truncate text-xs font-semibold">{g.name}</span>
                        <div
                          className="flex shrink-0 items-center gap-1"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <span className="wing-tabular rounded-full bg-white/8 px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-secondary)]">
                            {count}
                          </span>
                          <GlassDropdownMenu>
                            <GlassDropdownMenuTrigger
                              aria-label={`${g.name} 操作`}
                              className="grid size-6 place-items-center rounded-md text-[var(--ink-muted)] hover:bg-white/10 hover:text-[var(--ink-primary)]"
                            >
                              <MoreHorizontal className="size-3.5" />
                            </GlassDropdownMenuTrigger>
                            <GlassDropdownMenuContent>
                              <GlassDropdownMenuItem onSelect={() => onOpenAggregateEditor(g)}>
                                <Edit3 className="size-3.5" />
                                编辑节点
                              </GlassDropdownMenuItem>
                              <GlassDropdownMenuSeparator />
                              <GlassDropdownMenuItem
                                destructive
                                onSelect={() => void handleDeleteAggregate(g)}
                              >
                                <Trash2 className="size-3.5" />
                                删除
                              </GlassDropdownMenuItem>
                            </GlassDropdownMenuContent>
                          </GlassDropdownMenu>
                        </div>
                      </div>
                    )
                  })
                ))}
            </aside>
          )}

          {/* Right Node Grid Panel (plain container + Mouse Spotlight Cards) */}
          <section className="wing-panel flex min-h-0 flex-col overflow-hidden p-3">
            <div className="min-h-0 flex-1 overflow-y-auto pr-0.5">
              {visibleNodes.length === 0 ? (
                <div className="flex h-full min-h-[200px] flex-col items-center justify-center gap-2 text-xs text-[var(--ink-muted)]">
                  <span>暂无节点</span>
                </div>
              ) : (
                <SpotlightGroup className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-3">
                  {visibleNodes.map((node) => {
                    const rowKey = `${node.fileName}:${node.subIndex}`
                    const isActive =
                      node.name === status.activeNodeName &&
                      node.fileName === status.activeNodeFileName
                    const lat = formatLatency(node.latency)
                    const isTesting = testingKey === rowKey
                    const isSpeedTesting = speedTestingKey === rowKey
                    const justSwitched =
                      isActive && lastSwitchMeta && lastSwitchMeta.name === node.name

                    return (
                      <div
                        key={rowKey}
                        role="button"
                        tabIndex={0}
                        onClick={() => void onSelectNode(node)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault()
                            void onSelectNode(node)
                          }
                        }}
                        className={`wing-spotlight-card flex cursor-pointer flex-col justify-between gap-2.5 p-3 text-left outline-none focus-visible:ring-2 focus-visible:ring-sky-400/60 ${
                          isActive
                            ? 'border-sky-400/50 bg-sky-500/12 shadow-[0_0_0_1px_rgba(56,189,248,0.22)]'
                            : ''
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={`grid size-5 shrink-0 place-items-center rounded-full border text-[10px] ${
                                isActive
                                  ? 'border-sky-400 bg-sky-500 text-white'
                                  : 'border-[var(--surface-border-strong)] text-transparent'
                              }`}
                            >
                              <Check className="size-3" />
                            </span>
                            <span className="truncate text-[13px] font-medium leading-snug">
                              {node.name}
                            </span>
                          </div>

                          <div onClick={(e) => e.stopPropagation()} className="shrink-0">
                            <GlassDropdownMenu>
                              <GlassDropdownMenuTrigger
                                aria-label={`${node.name} 菜单`}
                                className="grid size-6 place-items-center rounded-md text-[var(--ink-muted)] hover:bg-white/10 hover:text-[var(--ink-primary)]"
                              >
                                <MoreHorizontal className="size-3.5" />
                              </GlassDropdownMenuTrigger>
                              <GlassDropdownMenuContent>
                                <GlassDropdownMenuItem onSelect={() => void handleTestSingle(node)}>
                                  <Activity className="size-3.5" />
                                  延迟测试
                                </GlassDropdownMenuItem>
                                <GlassDropdownMenuItem
                                  disabled={isSpeedTesting}
                                  onSelect={() => void handleSpeedTest(node)}
                                >
                                  <Gauge className="size-3.5" />
                                  带宽测速
                                </GlassDropdownMenuItem>
                                <GlassDropdownMenuItem onSelect={() => void handleShareNode(node)}>
                                  <Share2 className="size-3.5" />
                                  分享
                                </GlassDropdownMenuItem>
                                <GlassDropdownMenuSeparator />
                                <GlassDropdownMenuItem
                                  destructive
                                  onSelect={() => void handleDeleteNode(node)}
                                >
                                  <Trash2 className="size-3.5" />
                                  删除
                                </GlassDropdownMenuItem>
                              </GlassDropdownMenuContent>
                            </GlassDropdownMenu>
                          </div>
                        </div>

                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase ${protocolBadgeTone(node.type)}`}
                            >
                              {node.type}
                            </span>
                            {node.speed > 0 && (
                              <span className="wing-tabular font-mono text-[10px] text-[var(--ink-secondary)]">
                                {formatSpeed(node.speed)}
                              </span>
                            )}
                            {justSwitched && (
                              <span className="wing-tabular inline-flex items-center gap-0.5 rounded-md bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-400">
                                {lastSwitchMeta.warmHit && <Zap className="size-2.5" />}
                                {lastSwitchMeta.elapsedMs}ms
                              </span>
                            )}
                          </div>

                          <button
                            type="button"
                            aria-label={`测速 ${node.name}`}
                            onClick={(e) => {
                              e.stopPropagation()
                              void handleTestSingle(node)
                            }}
                            className={`wing-tabular rounded-md px-1.5 py-0.5 font-mono text-[11px] font-medium transition-colors hover:bg-white/10 ${
                              isTesting
                                ? 'animate-pulse text-sky-400'
                                : lat.tone === 'fast'
                                  ? 'text-emerald-400'
                                  : lat.tone === 'mid'
                                    ? 'text-amber-400'
                                    : lat.tone === 'slow' || lat.tone === 'timeout'
                                      ? 'text-rose-400'
                                      : 'text-[var(--ink-muted)]'
                            }`}
                          >
                            {isTesting ? '…' : lat.text}
                          </button>
                        </div>
                      </div>
                    )
                  })}
                </SpotlightGroup>
              )}
            </div>
          </section>
        </div>
      )}

      {/* Apple HIG Alert Confirmation Dialog */}
      <GlassDialog alert controller={askConfirm.controller}>
        <GlassDialogContent>
          <GlassDialogTitle>{confirmTitle}</GlassDialogTitle>
          {confirmDesc && <GlassDialogDescription>{confirmDesc}</GlassDialogDescription>}
          <GlassDialogFooter>
            <GlassDialogClose>取消</GlassDialogClose>
            <GlassDialogClose variant="solid" value="confirm">
              {confirmActionLabel}
            </GlassDialogClose>
          </GlassDialogFooter>
        </GlassDialogContent>
      </GlassDialog>
    </div>
  )
}
