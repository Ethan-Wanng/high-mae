export type NetworkPreset = 'direct' | 'proxy' | 'tun' | 'proxy_tun'
export type MainTab = 'nodes' | 'dashboard' | 'sitecheck' | 'settings' | 'help'
export type NodeSourceMode = 'subscription' | 'aggregate' | 'custom' | 'auto' | 'auto_nodes'
export type ThemeMode = 'system' | 'dark' | 'light'

export interface WingStatus {
  version?: string
  isAdmin?: boolean
  proxy: boolean
  proxyPending: boolean
  mode: 'Rule' | 'Global' | string
  tun: boolean
  tunnel?: boolean
  tunPending: boolean
  webrtc: boolean
  speedIn: number
  speedOut: number
  connections?: number
  activeNodeName: string
  activeNodeType: string
  activeNodeGroup: string
  activeNodeFileName: string
  activeNodeSource: string
  warmPoolSize?: number
}

export interface GlobalNodeInfo {
  index: number
  name: string
  type: string
  latency: number
  speed: number
  active: boolean
  group: string
  fileName: string
  subIndex: number
  sourceFile?: string
  sourceName?: string
}

export interface SubscriptionTraffic {
  upload: number
  download: number
  used: number
  total: number
  remaining: number
  expire?: number
  reset_at?: number
  reset_day?: number
  updated_at?: number
}

export interface SupplierInfo {
  name: string
  fileName: string
  url: string
  active: boolean
  traffic?: SubscriptionTraffic
  updateIntervalMinutes: number
  lastUpdatedAt?: number
  available: boolean
}

export interface AggregateGroup {
  name: string
  fileName: string
  active: boolean
}

export interface ProtocolNode {
  type: string
  name: string
  server: string
  port: number
  group?: string
  sourceFile?: string
  sourceKey?: string
  sourceName?: string
  [key: string]: unknown
}

export interface SubGroupWithNodes {
  fileName: string
  subName: string
  nodes: ProtocolNode[]
}

export interface SystemConfig {
  proxyPort: string
  preventBingCNRedirect: boolean
  preferIPv6: boolean
  autoRestartAsAdmin: boolean
  startupEnabled: boolean
  themeMode: ThemeMode
}

export interface CustomRule {
  type: 'domain' | 'domain_suffix' | 'domain_keyword' | string
  value: string
  action?: string
}

export interface RuleGroup {
  id: string
  name: string
  action: 'direct' | 'proxy' | 'reject' | string
  rules: CustomRule[]
}

export interface CmdRule {
  pattern: string
  type: 'prefix' | 'exact' | string
  action: 'direct' | 'proxy' | 'reject' | string
}

export interface DNSServer {
  name: string
  addr: string
}

export interface DNSRule {
  type: string
  value: string
  server: string
}

export interface DNSConfig {
  autoOverwrite: boolean
  defaultServer: string
  servers: DNSServer[]
  rules: DNSRule[]
}

export interface SiteTestTarget {
  id: string
  name: string
  category: string
  url: string
  preset: boolean
}

export interface SiteTestResult {
  id: string
  name: string
  category: string
  url: string
  ok: boolean
  statusCode?: number
  latencyMs?: number
  message: string
}

export interface TrafficSession {
  id?: string
  date?: string
  startTime?: string
  endTime?: string
  duration?: string
  mode?: string
  proxyIn?: number
  proxyOut?: number
  proxyBytes?: number
  directBytes?: number
  totalBytes?: number
  active?: boolean
  status?: string
  nodeBytes?: Record<string, number>
  [key: string]: unknown
}

export interface ConnLogEntry {
  id: number
  target: string
  node: string
  in: number
  out: number
  closed: boolean
  startTime?: string
  [key: string]: unknown
}

export interface StatsPayload {
  goroutines: number
  speedIn: number
  speedOut: number
  uptime: number
  connections: number
  activeSpeedtests: number
  activeDNSQueries: number
  totalIn: number
  totalOut: number
  memAlloc?: number
  memSys?: number
  heapInuse?: number
  heapReleased?: number
  logs?: ConnLogEntry[]
  trafficSessions?: TrafficSession[]
}

export type AutoSelectRuleType =
  | 'exclude_keyword'
  | 'include_region'
  | 'include_node'
  | 'include_subscription'
  | 'include_aggregate_group'
  | 'include_protocol'
  | 'exclude_protocol'

export interface AutoSelectRule {
  id: string
  type: AutoSelectRuleType
  value: string
}

export interface AutoSelectConfig {
  enabled: boolean
  scope: 'all' | 'subscription' | 'aggregate'
  subscriptionFiles: string[]
  aggregateFiles: string[]
  siteMode: 'none' | 'any' | 'all'
  siteIds: string[]
  rules: AutoSelectRule[]
  discardedRules: AutoSelectRule[]
}

export interface AppUpdateInfo {
  ok: boolean
  available: boolean
  currentVersion: string
  latestVersion?: string
  name?: string
  pageUrl?: string
  downloadUrl?: string
  installerUrl?: string
  canSelfUpdate?: boolean
  msg?: string
  error?: string
}

export interface SwitchResponse {
  ok: boolean
  pending?: boolean
  superseded?: boolean
  elapsedMs?: number
  warmHit?: boolean
  activeNodeName?: string
  activeNodeType?: string
  activeNodeGroup?: string
  activeNodeFileName?: string
  msg?: string
}
