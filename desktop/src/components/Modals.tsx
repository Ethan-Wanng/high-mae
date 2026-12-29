import { Check, Copy, Plus, Search, Trash2, Upload } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'

import { GlassButton, GlassTabs } from '@/components/liquid-glass'
import { Checkbox } from '@/components/liquid-glass/controls/Checkbox'
import { Switch } from '@/components/liquid-glass/controls/Switch'
import {
  GlassDialog,
  GlassDialogClose,
  GlassDialogContent,
  GlassDialogFooter,
  GlassDialogTitle,
} from '@/components/liquid-glass/glass-dialog'
import { GlassInput } from '@/components/liquid-glass/glass-input'
import { GlassSelect } from '@/components/liquid-glass/glass-select'
import { toast } from '@/components/liquid-glass/glass-toast'
import { QrCodeSvg } from '@/components/QrCodeSvg'
import { wingApi } from '@/lib/api'
import type {
  AggregateGroup,
  CmdRule,
  DNSConfig,
  ProtocolNode,
  RuleGroup,
  SubGroupWithNodes,
  SupplierInfo,
} from '@/lib/types'

/* -------------------------------- Share Dialog -------------------------------- */
export function ShareDialog({
  open,
  title,
  text,
  onOpenChange,
}: {
  open: boolean
  title: string
  text: string
  onOpenChange: (open: boolean) => void
}) {
  const [copied, setCopied] = useState(false)

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      toast.success('已复制')
      setTimeout(() => setCopied(false), 1600)
    } catch {
      toast.error('复制失败')
    }
  }

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="max-w-md">
        <GlassDialogTitle>{title}</GlassDialogTitle>
        <div className="flex flex-col items-center gap-4">
          <QrCodeSvg text={text} size={184} />
          <textarea
            readOnly
            value={text}
            rows={3}
            className="wing-input w-full resize-none px-3 py-2 font-mono text-xs"
          />
        </div>
        <GlassDialogFooter>
          <GlassDialogClose>关闭</GlassDialogClose>
          <GlassDialogClose
            variant="solid"
            onClick={() => {
              void copy()
            }}
          >
            <span className="inline-flex items-center gap-1.5">
              {copied ? <Check className="size-4" /> : <Copy className="size-4" />}
              复制链接
            </span>
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  )
}

/* ----------------------------- Import Subscription ---------------------------- */
export function ImportSubscriptionDialog({
  open,
  onOpenChange,
  onImported,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onImported: () => Promise<void>
}) {
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async () => {
    setBusy(true)
    try {
      const res = await wingApi.importSubscription(input.trim() || undefined)
      if (!res.ok) {
        toast.error(res.msg || '导入失败')
        return
      }
      toast.success('订阅已导入')
      setInput('')
      onOpenChange(false)
      await onImported()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '导入失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="max-w-md">
        <GlassDialogTitle>导入订阅</GlassDialogTitle>
        <div className="flex flex-col gap-3">
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            rows={4}
            placeholder="https://example.com/sub"
            className="wing-input w-full resize-none px-3 py-2.5 text-sm"
          />
          <div className="flex justify-end">
            <GlassButton
              size="sm"
              onClick={async () => {
                try {
                  const clip = await navigator.clipboard.readText()
                  if (clip) setInput(clip)
                } catch {
                  // Fallback handled by backend clipboard read if left empty
                }
              }}
            >
              读取剪贴板
            </GlassButton>
          </div>
        </div>
        <GlassDialogFooter>
          <GlassDialogClose>取消</GlassDialogClose>
          <GlassDialogClose
            variant="solid"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault()
              void submit()
            }}
          >
            {busy ? '导入中…' : '导入'}
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  )
}

/* ------------------------------- Add Custom Node ------------------------------ */
export function AddNodeDialog({
  open,
  onOpenChange,
  onAdded,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onAdded: () => Promise<void>
}) {
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const text = await file.text()
    setInput(text)
    e.target.value = ''
  }

  const submit = async () => {
    if (!input.trim()) {
      toast.warning('请输入节点链接')
      return
    }
    setBusy(true)
    try {
      const res = await wingApi.addNode(input.trim())
      if (!res.ok) {
        toast.error(res.msg || '添加失败')
        return
      }
      toast.success(res.msg || '已添加')
      setInput('')
      onOpenChange(false)
      await onAdded()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '添加失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="max-w-md">
        <GlassDialogTitle>添加节点</GlassDialogTitle>
        <div className="flex flex-col gap-3">
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            rows={5}
            placeholder="vless:// · hy2:// · trojan:// · ss://"
            className="wing-input w-full resize-none px-3 py-2.5 font-mono text-xs"
          />
          <div className="flex items-center gap-2">
            <label className="cursor-pointer">
              <input type="file" className="hidden" onChange={handleFile} />
              <span className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/15 bg-white/5 px-3 text-xs font-medium hover:bg-white/10">
                <Upload className="size-3.5" />
                选择文件
              </span>
            </label>
          </div>
        </div>
        <GlassDialogFooter>
          <GlassDialogClose>取消</GlassDialogClose>
          <GlassDialogClose
            variant="solid"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault()
              void submit()
            }}
          >
            {busy ? '添加中…' : '添加'}
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  )
}

/* ------------------------------- Edit Supplier -------------------------------- */
export function EditSupplierDialog({
  supplier,
  open,
  onOpenChange,
  onSaved,
}: {
  supplier: SupplierInfo | null
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: () => Promise<void>
}) {
  const [url, setUrl] = useState('')
  const [interval, setInterval] = useState('360')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!open || !supplier) return
    setInterval(String(supplier.updateIntervalMinutes || 360))
    setUrl('')
    wingApi
      .getSupplierUrl(supplier.fileName)
      .then((res) => {
        if (res.ok && res.url) setUrl(res.url)
      })
      .catch(() => {})
  }, [open, supplier])

  const submit = async () => {
    if (!supplier) return
    const mins = Math.max(15, Number(interval) || 360)
    if (!url.trim()) {
      toast.warning('请输入订阅链接')
      return
    }
    setBusy(true)
    try {
      const res = await wingApi.editSupplier(supplier.fileName, url.trim(), mins)
      if (!res.ok) {
        toast.error(res.msg || '保存失败')
        return
      }
      toast.success('已保存')
      onOpenChange(false)
      await onSaved()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '保存失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="max-w-md">
        <GlassDialogTitle>编辑订阅组</GlassDialogTitle>
        <div className="flex flex-col gap-3">
          <label className="flex flex-col gap-1.5 text-xs font-medium text-[var(--ink-secondary)]">
            <span>订阅链接</span>
            <textarea
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              rows={3}
              placeholder="https://example.com/sub"
              className="wing-input w-full resize-none px-3 py-2 text-xs text-[var(--ink-primary)]"
            />
          </label>
          <label className="flex flex-col gap-1.5 text-xs font-medium text-[var(--ink-secondary)]">
            <span>自动更新间隔（分钟）</span>
            <input
              type="number"
              min={15}
              step={15}
              value={interval}
              onChange={(e) => setInterval(e.target.value)}
              className="wing-input h-10 px-3 text-sm text-[var(--ink-primary)]"
            />
          </label>
        </div>
        <GlassDialogFooter>
          <GlassDialogClose>取消</GlassDialogClose>
          <GlassDialogClose
            variant="solid"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault()
              void submit()
            }}
          >
            {busy ? '保存中…' : '保存'}
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  )
}

/* ----------------------------- Aggregate Editor ------------------------------- */
function nodeKey(n: ProtocolNode): string {
  return `${n.sourceFile || ''}|${n.type}|${n.name}|${n.server}|${n.port}`
}

export function AggregateGroupDialog({
  open,
  editingGroup,
  onOpenChange,
  onSaved,
}: {
  open: boolean
  editingGroup: AggregateGroup | null
  onOpenChange: (open: boolean) => void
  onSaved: () => Promise<void>
}) {
  const [name, setName] = useState('')
  const [sources, setSources] = useState<SubGroupWithNodes[]>([])
  const [activeSource, setActiveSource] = useState<string>('')
  const [selectedMap, setSelectedMap] = useState<Map<string, ProtocolNode>>(new Map())
  const [search, setSearch] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!open) return
    setSearch('')
    setName(editingGroup?.name || '')
    Promise.all([
      wingApi.getAllNodesAllSubs(),
      editingGroup ? wingApi.getAggregateGroupNodes(editingGroup.fileName) : Promise.resolve([]),
    ])
      .then(([allSubs, existing]) => {
        setSources(allSubs)
        setActiveSource(allSubs[0]?.fileName || '')
        const map = new Map<string, ProtocolNode>()
        for (const n of existing) {
          map.set(nodeKey(n), n)
        }
        setSelectedMap(map)
      })
      .catch(() => {})
  }, [open, editingGroup])

  const currentNodes = useMemo(() => {
    const group = sources.find((s) => s.fileName === activeSource)
    if (!group) return []
    const q = search.trim().toLowerCase()
    if (!q) return group.nodes
    return group.nodes.filter(
      (n) => n.name.toLowerCase().includes(q) || n.type.toLowerCase().includes(q),
    )
  }, [sources, activeSource, search])

  const toggleNode = (node: ProtocolNode, checked: boolean) => {
    setSelectedMap((prev) => {
      const next = new Map(prev)
      const k = nodeKey(node)
      if (checked) next.set(k, node)
      else next.delete(k)
      return next
    })
  }

  const submit = async () => {
    const list = Array.from(selectedMap.values())
    if (list.length === 0) {
      toast.warning('请至少选择一个节点')
      return
    }
    setBusy(true)
    try {
      if (editingGroup) {
        const res = await wingApi.setAggregateGroupNodes(editingGroup.fileName, list)
        if (!res.ok) throw new Error(res.msg || '保存失败')
        toast.success('聚合组已更新')
      } else {
        if (!name.trim()) {
          toast.warning('请输入名称')
          setBusy(false)
          return
        }
        const res = await wingApi.createAggregateGroup(name.trim(), list)
        if (!res.ok) throw new Error(res.msg || '创建失败')
        toast.success('聚合组已创建')
      }
      onOpenChange(false)
      await onSaved()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="!w-[min(44rem,calc(100%-2rem))]">
        <GlassDialogTitle>
          {editingGroup ? `编辑聚合组 · ${editingGroup.name}` : '新建聚合组'}
        </GlassDialogTitle>
        <div className="flex max-h-[60vh] min-h-0 flex-col gap-3 overflow-y-auto pr-1">
          <div className="flex items-center gap-2">
            {!editingGroup && (
              <GlassInput
                size="md"
                value={name}
                onValueChange={setName}
                placeholder="聚合组名称"
                className="flex-1"
              />
            )}
            <span className="wing-tabular rounded-full border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-medium">
              {selectedMap.size} 已选
            </span>
            <GlassButton size="sm" onClick={() => setSelectedMap(new Map())}>
              清空
            </GlassButton>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {sources.map((s) => (
              <button
                key={s.fileName}
                type="button"
                onClick={() => setActiveSource(s.fileName)}
                className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                  activeSource === s.fileName
                    ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-400/40'
                    : 'bg-white/5 text-[var(--ink-secondary)] hover:bg-white/10'
                }`}
              >
                {s.subName} ({s.nodes.length})
              </button>
            ))}
          </div>

          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-[var(--ink-muted)]" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="筛选节点"
              className="wing-input h-9 w-full pl-9 pr-3 text-xs"
            />
          </div>

          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
            {currentNodes.map((n, i) => {
              const k = nodeKey(n)
              const checked = selectedMap.has(k)
              return (
                <div
                  key={`${k}_${i}`}
                  onClick={() => toggleNode(n, !checked)}
                  className={`flex cursor-pointer items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs transition-colors ${
                    checked
                      ? 'border-sky-400/40 bg-sky-500/12'
                      : 'border-[var(--surface-border)] bg-[var(--surface-panel)] hover:bg-[var(--surface-panel-strong)]'
                  }`}
                >
                  <Checkbox
                    size="sm"
                    checked={checked}
                    onChange={(v) => toggleNode(n, v)}
                    label={n.name}
                  />
                  <span className="shrink-0 font-mono text-[10px] uppercase text-[var(--ink-muted)]">
                    {n.type}
                  </span>
                </div>
              )
            })}
            {currentNodes.length === 0 && (
              <div className="col-span-2 py-8 text-center text-xs text-[var(--ink-muted)]">暂无节点</div>
            )}
          </div>
        </div>
        <GlassDialogFooter>
          <GlassDialogClose>取消</GlassDialogClose>
          <GlassDialogClose
            variant="solid"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault()
              void submit()
            }}
          >
            {busy ? '保存中…' : editingGroup ? '保存' : '创建'}
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  )
}

/* ------------------------------- Rules Editor --------------------------------- */
export function RulesDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const [tab, setTab] = useState<'domain' | 'cmd'>('domain')
  const [groups, setGroups] = useState<RuleGroup[]>([])
  const [cmdRules, setCmdRules] = useState<CmdRule[]>([])
  const [activeGroupId, setActiveGroupId] = useState<string>('')
  const [newGroupName, setNewGroupName] = useState('')
  const [newGroupAction, setNewGroupAction] = useState<string | null>('direct')
  const [ruleType, setRuleType] = useState<string | null>('domain_suffix')
  const [ruleValue, setRuleValue] = useState('')
  const [ruleSearch, setRuleSearch] = useState('')
  const [cmdType, setCmdType] = useState<string | null>('prefix')
  const [cmdPattern, setCmdPattern] = useState('')
  const [cmdAction, setCmdAction] = useState<string | null>('direct')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!open) return
    Promise.all([wingApi.getRules(), wingApi.getCmdRules()])
      .then(([g, c]) => {
        setGroups(g)
        setCmdRules(c)
        if (g.length > 0) setActiveGroupId((prev) => (g.some((x) => x.id === prev) ? prev : g[0].id))
      })
      .catch(() => {})
  }, [open])

  const activeGroup = useMemo(
    () => groups.find((g) => g.id === activeGroupId) || groups[0],
    [groups, activeGroupId],
  )

  const visibleRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase()
    if (!q) {
      return (activeGroup?.rules || []).map((r, idx) => ({
        groupId: activeGroup?.id || '',
        groupName: activeGroup?.name || '',
        idx,
        rule: r,
      }))
    }
    const out: { groupId: string; groupName: string; idx: number; rule: RuleGroup['rules'][number] }[] = []
    for (const g of groups) {
      g.rules.forEach((r, idx) => {
        if (r.value.toLowerCase().includes(q) || g.name.toLowerCase().includes(q)) {
          out.push({ groupId: g.id, groupName: g.name, idx, rule: r })
        }
      })
    }
    return out
  }, [groups, activeGroup, ruleSearch])

  const addGroup = () => {
    const trimmed = newGroupName.trim()
    if (!trimmed) return
    const id = `group_${Date.now()}`
    const next: RuleGroup = { id, name: trimmed, action: newGroupAction || 'direct', rules: [] }
    setGroups((prev) => [...prev, next])
    setActiveGroupId(id)
    setNewGroupName('')
  }

  const removeActiveGroup = () => {
    if (!activeGroup) return
    setGroups((prev) => {
      const next = prev.filter((g) => g.id !== activeGroup.id)
      setActiveGroupId(next[0]?.id || '')
      return next
    })
  }

  const addDomainRule = () => {
    if (!activeGroup || !ruleValue.trim()) return
    const values = ruleValue
      .split(/[,，\n]+/)
      .map((v) => v.trim())
      .filter(Boolean)
    setGroups((prev) =>
      prev.map((g) =>
        g.id === activeGroup.id
          ? {
              ...g,
              rules: [...values.map((v) => ({ type: ruleType || 'domain_suffix', value: v })), ...g.rules],
            }
          : g,
      ),
    )
    setRuleValue('')
  }

  const removeDomainRule = (groupId: string, idx: number) => {
    setGroups((prev) =>
      prev.map((g) => (g.id === groupId ? { ...g, rules: g.rules.filter((_, i) => i !== idx) } : g)),
    )
  }

  const addCmd = () => {
    if (!cmdPattern.trim()) return
    setCmdRules((prev) => [
      { pattern: cmdPattern.trim(), type: cmdType || 'prefix', action: cmdAction || 'direct' },
      ...prev,
    ])
    setCmdPattern('')
  }

  const saveAll = async () => {
    setBusy(true)
    try {
      const res = await wingApi.applyRules(groups, cmdRules)
      if (!res.ok) throw new Error(res.msg || '保存失败')
      toast.success('规则已应用')
      onOpenChange(false)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '保存失败')
    } finally {
      setBusy(false)
    }
  }

  const resetDefaults = async () => {
    try {
      const res = await wingApi.resetRules()
      if (res.ok && res.groups) {
        setGroups(res.groups)
        setActiveGroupId(res.groups[0]?.id || '')
        toast.success('已恢复默认规则')
      }
    } catch {
      toast.error('恢复失败')
    }
  }

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="!w-[min(48rem,calc(100%-2rem))]">
        <GlassDialogTitle>规则分流</GlassDialogTitle>
        <div className="flex max-h-[62vh] min-h-0 flex-col gap-3 overflow-y-auto pr-1">
          <div className="flex items-center justify-between gap-2">
            <GlassTabs
              aria-label="规则分类"
              size="sm"
              value={tab}
              onValueChange={(v) => setTab(v as 'domain' | 'cmd')}
              options={[
                { value: 'domain', label: '域名规则' },
                { value: 'cmd', label: '命令行规则' },
              ]}
            />
            <GlassButton size="sm" onClick={resetDefaults}>
              恢复默认
            </GlassButton>
          </div>

          {tab === 'domain' ? (
            <>
              <div className="flex flex-wrap items-center gap-1.5">
                {groups.map((g) => (
                  <button
                    key={g.id}
                    type="button"
                    onClick={() => setActiveGroupId(g.id)}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                      activeGroup?.id === g.id
                        ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-400/40'
                        : 'bg-white/5 text-[var(--ink-secondary)] hover:bg-white/10'
                    }`}
                  >
                    {g.name} · {g.action} ({g.rules.length})
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end">
                <input
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  placeholder="新规则组名称"
                  className="wing-input h-12 px-3 text-sm"
                />
                <GlassSelect
                  label="动作"
                  placeholder="动作"
                  className="w-32"
                  value={newGroupAction}
                  onValueChange={setNewGroupAction}
                  options={[
                    { value: 'direct', label: '直连' },
                    { value: 'proxy', label: '代理' },
                    { value: 'reject', label: '拦截' },
                  ]}
                />
                <GlassButton size="lg" onClick={addGroup}>
                  新建组
                </GlassButton>
                <GlassButton size="lg" onClick={removeActiveGroup} disabled={!activeGroup}>
                  删除组
                </GlassButton>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-[auto_1fr_auto] sm:items-end">
                <GlassSelect
                  label="类型"
                  placeholder="类型"
                  className="w-36"
                  value={ruleType}
                  onValueChange={setRuleType}
                  options={[
                    { value: 'domain_suffix', label: '域名后缀' },
                    { value: 'domain_keyword', label: '关键字' },
                    { value: 'domain', label: '完整域名' },
                  ]}
                />
                <input
                  value={ruleValue}
                  onChange={(e) => setRuleValue(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && addDomainRule()}
                  placeholder="google.com"
                  className="wing-input h-12 px-3 text-sm"
                />
                <GlassButton
                  size="lg"
                  material="tinted"
                  className="bg-emerald-600 text-white"
                  icon={<Plus className="size-4" />}
                  iconPosition="start"
                  onClick={addDomainRule}
                >
                  添加
                </GlassButton>
              </div>

              <input
                value={ruleSearch}
                onChange={(e) => setRuleSearch(e.target.value)}
                placeholder="搜索规则"
                className="wing-input h-9 px-3 text-xs"
              />

              <div className="flex max-h-56 flex-col gap-1 overflow-y-auto">
                {visibleRules.slice(0, 150).map((item) => (
                  <div
                    key={`${item.groupId}_${item.idx}_${item.rule.value}`}
                    className="flex items-center justify-between gap-2 rounded-lg border border-[var(--surface-border)] bg-[var(--surface-panel)] px-3 py-1.5 text-xs"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="rounded bg-white/8 px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-secondary)]">
                        {item.rule.type}
                      </span>
                      <span className="truncate font-mono">{item.rule.value}</span>
                      {ruleSearch.trim() && (
                        <span className="text-[10px] text-[var(--ink-muted)]">{item.groupName}</span>
                      )}
                    </div>
                    <button
                      type="button"
                      aria-label="删除规则"
                      onClick={() => removeDomainRule(item.groupId, item.idx)}
                      className="rounded p-1 text-[var(--ink-muted)] hover:bg-rose-500/15 hover:text-rose-400"
                    >
                      <Trash2 className="size-3.5" />
                    </button>
                  </div>
                ))}
                {visibleRules.length > 150 && (
                  <div className="py-1 text-center text-[11px] text-[var(--ink-muted)]">
                    共 {visibleRules.length} 条 · 使用搜索精确定位
                  </div>
                )}
              </div>
            </>
          ) : (
            <>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-[auto_1fr_auto_auto] sm:items-end">
                <GlassSelect
                  label="匹配"
                  placeholder="匹配"
                  className="w-32"
                  value={cmdType}
                  onValueChange={setCmdType}
                  options={[
                    { value: 'prefix', label: '前缀' },
                    { value: 'exact', label: '完整' },
                  ]}
                />
                <input
                  value={cmdPattern}
                  onChange={(e) => setCmdPattern(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && addCmd()}
                  placeholder="go test"
                  className="wing-input h-12 px-3 font-mono text-sm"
                />
                <GlassSelect
                  label="动作"
                  placeholder="动作"
                  className="w-28"
                  value={cmdAction}
                  onValueChange={setCmdAction}
                  options={[
                    { value: 'direct', label: '直连' },
                    { value: 'proxy', label: '代理' },
                    { value: 'reject', label: '拦截' },
                  ]}
                />
                <GlassButton size="lg" material="tinted" className="bg-emerald-600 text-white" onClick={addCmd}>
                  添加
                </GlassButton>
              </div>
              <div className="flex flex-col gap-1.5">
                {cmdRules.map((r, idx) => (
                  <div
                    key={`${r.pattern}_${idx}`}
                    className="flex items-center justify-between rounded-xl border border-[var(--surface-border)] bg-[var(--surface-panel)] px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-white/8 px-1.5 py-0.5 text-[10px] text-[var(--ink-secondary)]">
                        {r.type}
                      </span>
                      <span className="font-mono">{r.pattern}</span>
                      <span className="rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] text-sky-400">
                        {r.action}
                      </span>
                    </div>
                    <button
                      type="button"
                      aria-label="删除命令规则"
                      onClick={() => setCmdRules((prev) => prev.filter((_, i) => i !== idx))}
                      className="rounded p-1 text-[var(--ink-muted)] hover:bg-rose-500/15 hover:text-rose-400"
                    >
                      <Trash2 className="size-3.5" />
                    </button>
                  </div>
                ))}
                {cmdRules.length === 0 && (
                  <div className="py-6 text-center text-xs text-[var(--ink-muted)]">暂无命令行规则</div>
                )}
              </div>
            </>
          )}
        </div>
        <GlassDialogFooter>
          <GlassDialogClose>取消</GlassDialogClose>
          <GlassDialogClose
            variant="solid"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault()
              void saveAll()
            }}
          >
            {busy ? '应用中…' : '保存并应用'}
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  )
}

/* -------------------------------- DNS Editor ---------------------------------- */
export function DNSDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const [config, setConfig] = useState<DNSConfig>({
    autoOverwrite: false,
    defaultServer: '',
    servers: [],
    rules: [],
  })
  const [srvName, setSrvName] = useState('')
  const [srvAddr, setSrvAddr] = useState('')
  const [ruleType, setRuleType] = useState<string | null>('domain_suffix')
  const [ruleVal, setRuleVal] = useState('')
  const [ruleSrv, setRuleSrv] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!open) return
    wingApi
      .getDNS()
      .then((cfg) => {
        setConfig({
          autoOverwrite: Boolean(cfg.autoOverwrite),
          defaultServer: cfg.defaultServer || cfg.servers?.[0]?.name || '',
          servers: cfg.servers || [],
          rules: cfg.rules || [],
        })
        setRuleSrv(cfg.defaultServer || cfg.servers?.[0]?.name || null)
      })
      .catch(() => {})
  }, [open])

  const serverOptions = useMemo(
    () => config.servers.map((s) => ({ value: s.name, label: `${s.name} (${s.addr})` })),
    [config.servers],
  )

  const addServer = () => {
    if (!srvName.trim() || !srvAddr.trim()) return
    setConfig((prev) => ({
      ...prev,
      servers: [...prev.servers, { name: srvName.trim(), addr: srvAddr.trim() }],
    }))
    setSrvName('')
    setSrvAddr('')
  }

  const addRule = () => {
    if (!ruleVal.trim() || !ruleSrv) return
    setConfig((prev) => ({
      ...prev,
      rules: [{ type: ruleType || 'domain_suffix', value: ruleVal.trim(), server: ruleSrv }, ...prev.rules],
    }))
    setRuleVal('')
  }

  const save = async () => {
    setBusy(true)
    try {
      await wingApi.saveDNS(config)
      toast.success('DNS 配置已保存')
      onOpenChange(false)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '保存失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="!w-[min(44rem,calc(100%-2rem))]">
        <GlassDialogTitle>DNS 管理</GlassDialogTitle>
        <div className="flex max-h-[60vh] min-h-0 flex-col gap-4 overflow-y-auto pr-1">
          <div className="flex items-center justify-between rounded-xl border border-[var(--surface-border)] bg-[var(--surface-panel)] px-4 py-3">
            <span className="text-sm font-medium">DNS 自动覆写 (127.0.0.2)</span>
            <Switch
              label=""
              size="md"
              checked={config.autoOverwrite}
              onChange={(v) => setConfig((prev) => ({ ...prev, autoOverwrite: v }))}
            />
          </div>

          <div className="flex flex-col gap-2">
            <span className="text-xs font-semibold text-[var(--ink-secondary)]">DNS 服务器</span>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1.4fr_auto]">
              <input
                value={srvName}
                onChange={(e) => setSrvName(e.target.value)}
                placeholder="名称"
                className="wing-input h-10 px-3 text-xs"
              />
              <input
                value={srvAddr}
                onChange={(e) => setSrvAddr(e.target.value)}
                placeholder="8.8.8.8:53"
                className="wing-input h-10 px-3 font-mono text-xs"
              />
              <GlassButton size="md" onClick={addServer}>
                添加
              </GlassButton>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {config.servers.map((s, idx) => (
                <span
                  key={`${s.name}_${idx}`}
                  className="inline-flex items-center gap-1.5 rounded-full border border-[var(--surface-border)] bg-[var(--surface-panel)] px-3 py-1 text-xs"
                >
                  <span className="font-medium">{s.name}</span>
                  <span className="font-mono text-[11px] text-[var(--ink-muted)]">{s.addr}</span>
                  <button
                    type="button"
                    aria-label={`删除 ${s.name}`}
                    onClick={() =>
                      setConfig((prev) => ({
                        ...prev,
                        servers: prev.servers.filter((_, i) => i !== idx),
                      }))
                    }
                    className="text-[var(--ink-muted)] hover:text-rose-400"
                  >
                    <Trash2 className="size-3" />
                  </button>
                </span>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--ink-secondary)]">分流规则</span>
              <GlassSelect
                label="默认服务器"
                placeholder="默认服务器"
                className="w-48"
                value={config.defaultServer || null}
                onValueChange={(v) => setConfig((prev) => ({ ...prev, defaultServer: v || '' }))}
                options={serverOptions}
              />
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-[auto_1fr_auto_auto] sm:items-end">
              <GlassSelect
                label="类型"
                placeholder="类型"
                className="w-32"
                value={ruleType}
                onValueChange={setRuleType}
                options={[
                  { value: 'domain_suffix', label: '后缀' },
                  { value: 'domain_keyword', label: '关键字' },
                  { value: 'domain', label: '完整' },
                ]}
              />
              <input
                value={ruleVal}
                onChange={(e) => setRuleVal(e.target.value)}
                placeholder="cn"
                className="wing-input h-12 px-3 font-mono text-xs"
              />
              <GlassSelect
                label="服务器"
                placeholder="服务器"
                className="w-36"
                value={ruleSrv}
                onValueChange={setRuleSrv}
                options={serverOptions}
              />
              <GlassButton size="lg" onClick={addRule}>
                添加
              </GlassButton>
            </div>

            <div className="flex max-h-40 flex-col gap-1 overflow-y-auto">
              {config.rules.map((r, idx) => (
                <div
                  key={`${r.value}_${idx}`}
                  className="flex items-center justify-between rounded-lg border border-[var(--surface-border)] bg-[var(--surface-panel)] px-3 py-1.5 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-white/8 px-1.5 py-0.5 text-[10px] text-[var(--ink-secondary)]">
                      {r.type}
                    </span>
                    <span className="font-mono">{r.value}</span>
                    <span className="text-[11px] text-sky-400">{r.server}</span>
                  </div>
                  <button
                    type="button"
                    aria-label="删除 DNS 规则"
                    onClick={() =>
                      setConfig((prev) => ({
                        ...prev,
                        rules: prev.rules.filter((_, i) => i !== idx),
                      }))
                    }
                    className="text-[var(--ink-muted)] hover:text-rose-400"
                  >
                    <Trash2 className="size-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
        <GlassDialogFooter>
          <GlassDialogClose>取消</GlassDialogClose>
          <GlassDialogClose
            variant="solid"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault()
              void save()
            }}
          >
            {busy ? '保存中…' : '保存'}
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  )
}
