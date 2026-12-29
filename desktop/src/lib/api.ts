import type {
  AggregateGroup,
  AppUpdateInfo,
  AutoSelectConfig,
  CmdRule,
  DNSConfig,
  GlobalNodeInfo,
  ProtocolNode,
  RuleGroup,
  SiteTestResult,
  SiteTestTarget,
  StatsPayload,
  SubGroupWithNodes,
  SupplierInfo,
  SwitchResponse,
  SystemConfig,
  WingStatus,
} from './types'

interface CoreConnection {
  baseUrl: string
  token: string
}

let cachedConn: CoreConnection | null = null
let connPromise: Promise<CoreConnection> | null = null

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

export async function getCoreConnection(): Promise<CoreConnection> {
  if (cachedConn) return cachedConn
  if (connPromise) return connPromise

  connPromise = (async () => {
    if (isTauriRuntime()) {
      try {
        const { invoke } = await import('@tauri-apps/api/core')
        const info = await invoke<{ base_url: string; token: string }>('get_core_connection')
        cachedConn = {
          baseUrl: info.base_url.replace(/\/$/, ''),
          token: info.token,
        }
        return cachedConn
      } catch {
        // Fallback for dev without Tauri command
      }
    }

    const metaToken = document.querySelector<HTMLMetaElement>('meta[name="wing-api-token"]')?.content?.trim() ?? ''
    const envBase = (import.meta.env.VITE_WING_API_BASE as string | undefined)?.trim() || 'http://127.0.0.1:10809'
    const envToken = (import.meta.env.VITE_WING_API_TOKEN as string | undefined)?.trim() || metaToken
    cachedConn = {
      baseUrl: envBase.replace(/\/$/, ''),
      token: envToken,
    }
    return cachedConn
  })()

  return connPromise
}

export async function syncTrayWithStatus(status: WingStatus, themeMode: string): Promise<void> {
  if (!isTauriRuntime()) return
  try {
    const { invoke } = await import('@tauri-apps/api/core')
    await invoke('sync_tray_state', {
      proxy: status.proxy,
      tun: status.tun,
      nodeName: status.activeNodeName || '',
      nodeType: status.activeNodeType || '',
      themeMode,
    })
  } catch {
    // Non-fatal in browser dev mode
  }
}

export async function requestTauriRestart(asAdmin = false): Promise<boolean> {
  if (!isTauriRuntime()) return false
  try {
    const { invoke } = await import('@tauri-apps/api/core')
    await invoke(asAdmin ? 'restart_as_admin' : 'restart_app')
    return true
  } catch {
    return false
  }
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const { baseUrl, token } = await getCoreConnection()
  const headers = new Headers(init?.headers)
  headers.set('X-Wing-Request', 'webui')
  if (token) headers.set('X-Wing-Token', token)
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(`${baseUrl}${path}`, {
    ...init,
    headers,
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(text.trim() || `HTTP ${res.status}`)
  }
  const contentType = res.headers.get('content-type') || ''
  if (contentType.includes('application/json')) {
    return (await res.json()) as T
  }
  return undefined as T
}

export async function openEventStream(handlers: {
  onStatus?: (status: WingStatus) => void
  onSpeed?: (speed: { speedIn: number; speedOut: number; connections: number; totalIn: number; totalOut: number }) => void
  onNodeSwitched?: (evt: { name: string; type: string; group: string; fileName: string; elapsedMs: number; warmHit: boolean }) => void
  onNodesChanged?: () => void
  onError?: () => void
}): Promise<() => void> {
  const { baseUrl, token } = await getCoreConnection()
  const url = `${baseUrl}/api/events?token=${encodeURIComponent(token)}`
  const es = new EventSource(url)

  es.addEventListener('status', (e) => {
    try {
      handlers.onStatus?.(JSON.parse((e as MessageEvent).data))
    } catch { /* ignore */ }
  })
  es.addEventListener('speed', (e) => {
    try {
      handlers.onSpeed?.(JSON.parse((e as MessageEvent).data))
    } catch { /* ignore */ }
  })
  es.addEventListener('node_switched', (e) => {
    try {
      handlers.onNodeSwitched?.(JSON.parse((e as MessageEvent).data))
    } catch { /* ignore */ }
  })
  es.addEventListener('nodes_changed', () => {
    handlers.onNodesChanged?.()
  })
  es.onerror = () => {
    handlers.onError?.()
  }

  return () => es.close()
}

export const wingApi = {
  getStatus: () => apiFetch<WingStatus>('/api/status'),
  getNodes: (file?: string) =>
    apiFetch<GlobalNodeInfo[]>(file ? `/api/nodes?file=${encodeURIComponent(file)}` : '/api/nodes').then((v) => v ?? []),
  switchNode: (node: Pick<GlobalNodeInfo, 'fileName' | 'subIndex' | 'name'>) =>
    apiFetch<SwitchResponse>(
      `/api/switch?file=${encodeURIComponent(node.fileName)}&sub=${node.subIndex}&name=${encodeURIComponent(node.name)}`,
      { method: 'POST' },
    ),
  prewarmNodes: (file?: string) =>
    apiFetch<{ ok: boolean; warmPoolSize: number }>(
      file ? `/api/prewarm?file=${encodeURIComponent(file)}` : '/api/prewarm',
      { method: 'POST' },
    ),
  setDirect: () => apiFetch<{ ok: boolean; msg?: string }>('/api/direct', { method: 'POST' }),
  action: (type: 'proxy' | 'tun' | 'mode' | 'webrtc', enable?: boolean) => {
    const q = enable === undefined ? '' : `&enable=${enable ? '1' : '0'}`
    return apiFetch<{ ok: boolean; pending?: boolean; requiresAdmin?: boolean; restarting?: boolean; msg?: string }>(
      `/api/action?type=${type}${q}`,
      { method: 'POST' },
    )
  },
  testSingle: (node: Pick<GlobalNodeInfo, 'fileName' | 'subIndex' | 'name' | 'active'>) =>
    apiFetch<{ latency: number }>(
      `/api/test_single?file=${encodeURIComponent(node.fileName)}&sub=${node.subIndex}&name=${encodeURIComponent(node.name)}${node.active ? '&current=1' : ''}`,
      { method: 'POST' },
    ),
  testAll: () => apiFetch<void>('/api/test_all', { method: 'POST' }),
  speedtest: (node: Pick<GlobalNodeInfo, 'fileName' | 'subIndex' | 'name' | 'active'>) =>
    apiFetch<{ ok: boolean; speed?: number; error?: string }>(
      `/api/speedtest?file=${encodeURIComponent(node.fileName)}&sub=${node.subIndex}&name=${encodeURIComponent(node.name)}${node.active ? '&current=1' : ''}`,
      { method: 'POST' },
    ),
  getNodeLink: (node: Pick<GlobalNodeInfo, 'fileName' | 'subIndex' | 'name'>) =>
    apiFetch<{ ok: boolean; link?: string; msg?: string }>(
      `/api/node_link?file=${encodeURIComponent(node.fileName)}&sub=${node.subIndex}&name=${encodeURIComponent(node.name)}`,
      { method: 'POST' },
    ),
  deleteNode: (node: Pick<GlobalNodeInfo, 'fileName' | 'subIndex' | 'name'>) =>
    apiFetch<{ ok: boolean; msg?: string }>(
      `/api/delete_node?file=${encodeURIComponent(node.fileName)}&sub=${node.subIndex}&name=${encodeURIComponent(node.name)}`,
      { method: 'POST' },
    ),
  addNode: (input: string) =>
    apiFetch<{ ok: boolean; msg?: string }>('/api/add_node', {
      method: 'POST',
      body: JSON.stringify({ input }),
    }),

  // Subscriptions
  getSuppliers: () => apiFetch<SupplierInfo[]>('/api/suppliers').then((v) => v ?? []),
  getSupplierUrl: (file: string) =>
    apiFetch<{ ok: boolean; url?: string }>(`/api/supplier_url?file=${encodeURIComponent(file)}`, { method: 'POST' }),
  importSubscription: (input?: string) =>
    apiFetch<{ ok: boolean; msg?: string }>('/api/import_subscription', {
      method: 'POST',
      body: input ? JSON.stringify({ input }) : undefined,
    }),
  updateSupplier: (file: string) =>
    apiFetch<{ ok: boolean; msg?: string }>(`/api/update_supplier?file=${encodeURIComponent(file)}`, { method: 'POST' }),
  editSupplier: (file: string, url: string, updateIntervalMinutes: number) =>
    apiFetch<{ ok: boolean; msg?: string }>(`/api/edit_supplier?file=${encodeURIComponent(file)}`, {
      method: 'POST',
      body: JSON.stringify({ url, updateIntervalMinutes }),
    }),
  deleteSupplier: (file: string) =>
    apiFetch<{ ok: boolean }>(`/api/delete_supplier?file=${encodeURIComponent(file)}`, { method: 'POST' }),

  // Aggregate groups
  getAggregateGroups: () => apiFetch<AggregateGroup[]>('/api/aggregate_groups').then((v) => v ?? []),
  getAllNodesAllSubs: () => apiFetch<SubGroupWithNodes[]>('/api/all_nodes_all_subs').then((v) => v ?? []),
  getAggregateGroupNodes: (file: string) =>
    apiFetch<ProtocolNode[]>(`/api/aggregate_group_nodes?file=${encodeURIComponent(file)}`).then((v) => v ?? []),
  createAggregateGroup: (name: string, nodes: ProtocolNode[]) =>
    apiFetch<{ ok: boolean; fileName?: string; msg?: string }>('/api/create_aggregated_group', {
      method: 'POST',
      body: JSON.stringify({ name, nodes }),
    }),
  setAggregateGroupNodes: (file: string, nodes: ProtocolNode[]) =>
    apiFetch<{ ok: boolean; count?: number; msg?: string }>('/api/aggregate_group_set_nodes', {
      method: 'POST',
      body: JSON.stringify({ file, nodes }),
    }),
  deleteAggregateGroup: (file: string) =>
    apiFetch<{ ok: boolean }>(`/api/delete_aggregate_group?file=${encodeURIComponent(file)}`, { method: 'POST' }),

  // Auto select config
  getAutoSelectConfig: () => apiFetch<{ ok: boolean; config: AutoSelectConfig | null }>('/api/auto_select_config'),
  saveAutoSelectConfig: (config: AutoSelectConfig) =>
    apiFetch<{ ok: boolean; msg?: string }>('/api/auto_select_config', {
      method: 'POST',
      body: JSON.stringify(config),
    }),

  // Site check
  getSiteTargets: () => apiFetch<SiteTestTarget[]>('/api/site_targets').then((v) => v ?? []),
  addSiteTarget: (target: { name: string; category: string; url: string }) =>
    apiFetch<{ ok: boolean; target?: SiteTestTarget; msg?: string }>('/api/site_targets', {
      method: 'POST',
      body: JSON.stringify(target),
    }),
  deleteSiteTarget: (id: string) =>
    apiFetch<{ ok: boolean; msg?: string }>(`/api/site_targets?id=${encodeURIComponent(id)}`, { method: 'DELETE' }),
  runSiteTests: (id?: string) =>
    apiFetch<{ ok: boolean; node?: string; proxyReady?: boolean; results?: SiteTestResult[]; msg?: string }>(
      id ? `/api/site_test?id=${encodeURIComponent(id)}` : '/api/site_test',
      { method: 'POST' },
    ),

  // Dashboard & stats
  getStats: (summary = false) => apiFetch<StatsPayload>(summary ? '/api/stats?summary=1' : '/api/stats'),
  clearLogs: () => apiFetch<void>('/api/clear_logs', { method: 'POST' }),
  togglePrivacy: () => apiFetch<{ enabled: boolean }>('/api/privacy', { method: 'POST' }),

  // Rules & DNS
  getRules: () => apiFetch<RuleGroup[]>('/api/rules').then((v) => v ?? []),
  getCmdRules: () => apiFetch<CmdRule[]>('/api/cmd_rules').then((v) => v ?? []),
  applyRules: (ruleGroups: RuleGroup[], cmdRules: CmdRule[]) =>
    apiFetch<{ ok: boolean; msg?: string; ruleGroups?: RuleGroup[]; cmdRules?: CmdRule[] }>('/api/rules/apply', {
      method: 'POST',
      body: JSON.stringify({ ruleGroups, cmdRules }),
    }),
  resetRules: () => apiFetch<{ ok: boolean; groups?: RuleGroup[]; msg?: string }>('/api/rules/reset_default', { method: 'POST' }),
  sniffDirectDomains: () =>
    apiFetch<{ ok: boolean; added?: string[]; groups?: RuleGroup[]; msg?: string }>('/api/sniff_direct_domains', {
      method: 'POST',
    }),
  getDNS: () => apiFetch<DNSConfig>('/api/dns'),
  saveDNS: (config: DNSConfig) =>
    apiFetch<{ ok: boolean }>('/api/dns', {
      method: 'POST',
      body: JSON.stringify(config),
    }),

  // System config & lifecycle
  getSystemConfig: () => apiFetch<SystemConfig>('/api/system_config'),
  saveSystemConfig: (partial: Partial<SystemConfig>) =>
    apiFetch<{ ok: boolean; msg?: string }>('/api/system_config', {
      method: 'POST',
      body: JSON.stringify(partial),
    }),
  restart: () => apiFetch<{ ok: boolean; restarting?: boolean; msg?: string }>('/api/restart', { method: 'POST' }),
  restartAdmin: () => apiFetch<{ ok: boolean; restarting?: boolean; msg?: string }>('/api/restart_admin', { method: 'POST' }),
  checkUpdate: () => apiFetch<AppUpdateInfo>('/api/app_update'),
  installUpdate: () => apiFetch<{ ok: boolean; msg?: string }>('/api/app_update/install', { method: 'POST' }),
  openUpdate: (url?: string) =>
    apiFetch<{ ok: boolean; msg?: string }>('/api/app_update/open', {
      method: 'POST',
      body: JSON.stringify({ url: url || '' }),
    }),
}
