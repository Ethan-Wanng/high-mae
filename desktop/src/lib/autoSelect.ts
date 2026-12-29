import type { AutoSelectConfig, AutoSelectRule, AutoSelectRuleType, GlobalNodeInfo } from './types'

export const DEFAULT_AUTO_SELECT_CONFIG: AutoSelectConfig = {
  enabled: false,
  scope: 'all',
  subscriptionFiles: [],
  aggregateFiles: [],
  siteMode: 'none',
  siteIds: [],
  rules: [{ id: 'default_no_hk', type: 'exclude_keyword', value: '香港,HK,Hong Kong' }],
  discardedRules: [],
}

export const AUTO_RULE_LABELS: Record<AutoSelectRuleType, string> = {
  exclude_keyword: '排除关键字',
  include_region: '仅选地区',
  include_node: '仅选节点',
  include_subscription: '仅选订阅组',
  include_aggregate_group: '仅选聚合组',
  include_protocol: '仅用协议',
  exclude_protocol: '排除协议',
}

export function normalizeAutoSelectConfig(raw: AutoSelectConfig | null | undefined): AutoSelectConfig {
  if (!raw || typeof raw !== 'object') return { ...DEFAULT_AUTO_SELECT_CONFIG }
  return {
    enabled: Boolean(raw.enabled),
    scope: raw.scope === 'subscription' || raw.scope === 'aggregate' ? raw.scope : 'all',
    subscriptionFiles: Array.isArray(raw.subscriptionFiles) ? raw.subscriptionFiles : [],
    aggregateFiles: Array.isArray(raw.aggregateFiles) ? raw.aggregateFiles : [],
    siteMode: raw.siteMode === 'any' || raw.siteMode === 'all' ? raw.siteMode : 'none',
    siteIds: Array.isArray(raw.siteIds) ? raw.siteIds : [],
    rules: Array.isArray(raw.rules) ? raw.rules : [],
    discardedRules: Array.isArray(raw.discardedRules) ? raw.discardedRules : [],
  }
}

function splitTokens(val: string): string[] {
  return val
    .split(/[,，\n]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
}

export function filterAutoSelectCandidates(nodes: GlobalNodeInfo[], cfg: AutoSelectConfig): GlobalNodeInfo[] {
  let list = nodes.slice()

  if (cfg.scope === 'subscription' && cfg.subscriptionFiles.length > 0) {
    const allowed = new Set(cfg.subscriptionFiles)
    list = list.filter((n) => allowed.has(n.fileName))
  } else if (cfg.scope === 'aggregate' && cfg.aggregateFiles.length > 0) {
    const allowed = new Set(cfg.aggregateFiles)
    list = list.filter((n) => allowed.has(n.fileName))
  }

  const matchesAny = (haystack: string, tokens: string[]) => tokens.some((t) => haystack.includes(t))

  for (const rule of cfg.rules) {
    const tokens = splitTokens(rule.value)
    if (tokens.length === 0) continue

    list = list.filter((node) => {
      const name = node.name.toLowerCase()
      const group = node.group.toLowerCase()
      const proto = node.type.toLowerCase()
      const file = node.fileName.toLowerCase()

      switch (rule.type) {
        case 'exclude_keyword':
          return !matchesAny(name, tokens)
        case 'include_region':
        case 'include_node':
          return matchesAny(name, tokens)
        case 'include_subscription':
        case 'include_aggregate_group':
          return matchesAny(group, tokens) || matchesAny(file, tokens)
        case 'include_protocol':
          return tokens.includes(proto)
        case 'exclude_protocol':
          return !tokens.includes(proto)
        default:
          return true
      }
    })
  }

  return list.sort((a, b) => {
    const la = a.latency > 0 ? a.latency : Number.MAX_SAFE_INTEGER
    const lb = b.latency > 0 ? b.latency : Number.MAX_SAFE_INTEGER
    return la - lb
  })
}

export function makeAutoRule(type: AutoSelectRuleType, value: string): AutoSelectRule {
  return {
    id: `rule_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    type,
    value: value.trim(),
  }
}
