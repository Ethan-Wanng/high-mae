import { Globe, Play, Plus, Trash2 } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'

import { GlassActionButton, GlassButton } from '@/components/liquid-glass'
import {
  GlassDialog,
  GlassDialogClose,
  GlassDialogContent,
  GlassDialogFooter,
  GlassDialogTitle,
} from '@/components/liquid-glass/glass-dialog'
import { toast } from '@/components/liquid-glass/glass-toast'
import { SpotlightGroup } from '@/components/MicroInteractions'
import { wingApi } from '@/lib/api'
import type { SiteTestResult, SiteTestTarget, WingStatus } from '@/lib/types'

export function SiteCheckView({ status }: { status: WingStatus }) {
  const [targets, setTargets] = useState<SiteTestTarget[]>([])
  const [results, setResults] = useState<Record<string, SiteTestResult>>({})
  const [testingId, setTestingId] = useState<string | null>(null)
  const [addOpen, setAddOpen] = useState(false)
  const [name, setName] = useState('')
  const [category, setCategory] = useState('')
  const [url, setUrl] = useState('')

  const loadTargets = useCallback(async () => {
    try {
      setTargets(await wingApi.getSiteTargets())
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    void loadTargets()
  }, [loadTargets])

  const runAll = async () => {
    const res = await wingApi.runSiteTests()
    if (!res.ok) {
      toast.error(res.msg || '测试失败')
      throw new Error(res.msg || '测试失败')
    }
    const next: Record<string, SiteTestResult> = {}
    for (const r of res.results || []) {
      next[r.id] = r
    }
    setResults(next)
  }

  const runSingle = async (id: string) => {
    setTestingId(id)
    try {
      const res = await wingApi.runSiteTests(id)
      if (!res.ok) {
        toast.error(res.msg || '测试失败')
        return
      }
      if (res.results?.[0]) {
        const item = res.results[0]
        setResults((prev) => ({ ...prev, [item.id]: item }))
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '测试失败')
    } finally {
      setTestingId(null)
    }
  }

  const addTarget = async () => {
    if (!name.trim() || !url.trim()) {
      toast.warning('请输入名称与网址')
      return
    }
    const res = await wingApi.addSiteTarget({
      name: name.trim(),
      category: category.trim() || '自定义',
      url: url.trim(),
    })
    if (!res.ok) {
      toast.error(res.msg || '添加失败')
      return
    }
    toast.success('已添加')
    setName('')
    setCategory('')
    setUrl('')
    setAddOpen(false)
    await loadTargets()
  }

  const removeTarget = async (id: string) => {
    const res = await wingApi.deleteSiteTarget(id)
    if (!res.ok) {
      toast.error(res.msg || '删除失败')
      return
    }
    await loadTargets()
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="rounded-full border border-[var(--surface-border)] bg-[var(--surface-panel)] px-3 py-1.5 text-xs font-medium">
            {status.activeNodeName || '未选择节点'}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <GlassButton
            size="md"
            icon={<Plus className="size-4" />}
            iconPosition="start"
            onClick={() => setAddOpen(true)}
          >
            添加网站
          </GlassButton>
          <GlassActionButton
            size="md"
            material="tinted"
            className="bg-[#007AFF] text-white"
            pendingLabel="检测中"
            successLabel="已完成"
            errorLabel="重试"
            resetAfter={2200}
            onAction={runAll}
          >
            全部检测
          </GlassActionButton>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto pr-0.5">
        <SpotlightGroup className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {targets.map((target) => {
            const res = results[target.id]
            const isTesting = testingId === target.id
            return (
              <div
                key={target.id}
                className="wing-spotlight-card flex flex-col justify-between gap-3 p-4"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Globe className="size-4 shrink-0 text-[var(--ink-secondary)]" />
                      <span className="truncate text-sm font-semibold">{target.name}</span>
                    </div>
                    <div className="mt-1 truncate font-mono text-[11px] text-[var(--ink-muted)]">
                      {target.url}
                    </div>
                  </div>
                  <span className="shrink-0 rounded-full bg-white/8 px-2 py-0.5 text-[10px] text-[var(--ink-secondary)]">
                    {target.category}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <div className="wing-tabular flex items-center gap-2 text-xs">
                    <span
                      className={`size-2 rounded-full ${
                        isTesting
                          ? 'animate-pulse bg-sky-400'
                          : !res
                            ? 'bg-slate-500/50'
                            : res.ok
                              ? 'bg-emerald-400'
                              : 'bg-rose-400'
                      }`}
                    />
                    <span className={res ? (res.ok ? 'text-emerald-400' : 'text-rose-400') : 'text-[var(--ink-muted)]'}>
                      {isTesting ? '检测中' : res ? res.message : '未检测'}
                    </span>
                    {res?.latencyMs ? (
                      <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                        {res.latencyMs}ms
                      </span>
                    ) : null}
                  </div>

                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      aria-label={`检测 ${target.name}`}
                      disabled={isTesting}
                      onClick={() => void runSingle(target.id)}
                      className="rounded-lg p-1.5 text-[var(--ink-secondary)] hover:bg-white/10 hover:text-[var(--ink-primary)] disabled:opacity-40"
                    >
                      <Play className="size-3.5" />
                    </button>
                    {!target.preset && (
                      <button
                        type="button"
                        aria-label={`删除 ${target.name}`}
                        onClick={() => void removeTarget(target.id)}
                        className="rounded-lg p-1.5 text-[var(--ink-muted)] hover:bg-rose-500/15 hover:text-rose-400"
                      >
                        <Trash2 className="size-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            )
          })}
        </SpotlightGroup>
      </div>

      <GlassDialog open={addOpen} onOpenChange={setAddOpen}>
        <GlassDialogContent className="max-w-md">
          <GlassDialogTitle>添加测试网站</GlassDialogTitle>
          <div className="flex flex-col gap-3">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="名称（如 OpenAI）"
              className="wing-input h-11 px-3 text-sm"
            />
            <input
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              placeholder="分类（如 AI）"
              className="wing-input h-11 px-3 text-sm"
            />
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/"
              className="wing-input h-11 px-3 font-mono text-sm"
            />
          </div>
          <GlassDialogFooter>
            <GlassDialogClose>取消</GlassDialogClose>
            <GlassDialogClose
              variant="solid"
              onClick={(e) => {
                e.preventDefault()
                void addTarget()
              }}
            >
              添加
            </GlassDialogClose>
          </GlassDialogFooter>
        </GlassDialogContent>
      </GlassDialog>
    </div>
  )
}
