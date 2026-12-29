use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPreset {
    Direct,
    Proxy,
    Tun,
    ProxyTun,
}

impl NetworkPreset {
    pub fn from_flags(proxy: bool, tun: bool) -> Self {
        match (proxy, tun) {
            (true, true) => Self::ProxyTun,
            (true, false) => Self::Proxy,
            (false, true) => Self::Tun,
            (false, false) => Self::Direct,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "直连",
            Self::Proxy => "代理",
            Self::Tun => "TUN",
            Self::ProxyTun => "代理+TUN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainTab {
    Nodes,
    Dashboard,
    SiteCheck,
    Settings,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeSourceMode {
    Subscription,
    Aggregate,
    Custom,
    Auto,
    AutoNodes,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WingStatus {
    pub version: String,
    pub is_admin: bool,
    pub proxy: bool,
    pub proxy_pending: bool,
    pub mode: String,
    pub tun: bool,
    pub tun_pending: bool,
    pub webrtc: bool,
    pub speed_in: u64,
    pub speed_out: u64,
    pub connections: i32,
    pub active_node_name: String,
    pub active_node_type: String,
    pub active_node_group: String,
    pub active_node_file_name: String,
    pub active_node_source: String,
    pub warm_pool_size: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SpeedTick {
    pub speed_in: u64,
    pub speed_out: u64,
    pub connections: i32,
    pub total_in: u64,
    pub total_out: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NodeSwitchedEvent {
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub group: String,
    pub file_name: String,
    pub elapsed_ms: i64,
    pub warm_hit: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GlobalNodeInfo {
    pub index: i32,
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub latency: i64,
    pub speed: i64,
    pub active: bool,
    pub group: String,
    pub file_name: String,
    pub sub_index: i32,
    pub source_file: String,
    pub source_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionTraffic {
    pub upload: i64,
    pub download: i64,
    pub used: i64,
    pub total: i64,
    pub remaining: i64,
    pub expire: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SupplierInfo {
    pub name: String,
    pub file_name: String,
    pub url: String,
    pub active: bool,
    pub traffic: Option<SubscriptionTraffic>,
    pub update_interval_minutes: i64,
    pub last_updated_at: i64,
    pub available: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AggregateGroup {
    pub name: String,
    pub file_name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SubGroupWithNodes {
    pub file_name: String,
    pub sub_name: String,
    pub nodes: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SystemConfig {
    pub proxy_port: String,
    #[serde(rename = "preventBingCNRedirect")]
    pub prevent_bing_cn_redirect: bool,
    #[serde(rename = "preferIPv6")]
    pub prefer_ipv6: bool,
    pub auto_restart_as_admin: bool,
    pub startup_enabled: bool,
    pub theme_mode: String,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            proxy_port: "10808".to_string(),
            prevent_bing_cn_redirect: false,
            prefer_ipv6: false,
            auto_restart_as_admin: false,
            startup_enabled: false,
            theme_mode: "system".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomRule {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub value: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub action: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleGroup {
    pub id: String,
    pub name: String,
    pub action: String,
    pub rules: Vec<CustomRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CmdRule {
    pub pattern: String,
    #[serde(rename = "type")]
    pub rule_type: String,
    pub action: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DNSServer {
    pub id: String,
    pub name: String,
    pub address: String,
    #[serde(rename = "type")]
    pub server_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DNSRule {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub value: String,
    #[serde(rename = "serverId")]
    pub server_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DNSConfig {
    pub auto_overwrite: bool,
    pub default: String,
    pub servers: Vec<DNSServer>,
    pub rules: Vec<DNSRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteTestTarget {
    pub id: String,
    pub name: String,
    pub category: String,
    pub url: String,
    pub preset: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SiteTestResult {
    pub id: String,
    pub name: String,
    pub category: String,
    pub url: String,
    pub ok: bool,
    pub status_code: i32,
    pub latency_ms: i64,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficSession {
    pub id: i64,
    pub start_time: String,
    pub end_time: String,
    pub duration: String,
    pub mode: String,
    pub proxy_in: u64,
    pub proxy_out: u64,
    pub proxy_total: u64,
    pub direct_in: u64,
    pub direct_out: u64,
    pub direct_total: u64,
    pub total: u64,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficSessionResponse {
    pub current: Option<TrafficSession>,
    pub history: Vec<TrafficSession>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnLogEntry {
    pub id: i64,
    pub start_time: String,
    pub end_time: String,
    pub duration: String,
    pub target: String,
    pub node: String,
    pub inbound: u64,
    pub outbound: u64,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NodeTrafficStats {
    pub node: String,
    pub inbound: u64,
    pub outbound: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HistoryResponse {
    pub logs: Vec<ConnLogEntry>,
    pub node_traffic: Vec<NodeTrafficStats>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StatsPayload {
    pub goroutines: i32,
    pub speed_in: u64,
    pub speed_out: u64,
    pub uptime: f64,
    pub connections: i32,
    pub total_in: u64,
    pub total_out: u64,
    pub mem_alloc: u64,
    pub mem_sys: u64,
    pub logs: Option<Vec<ConnLogEntry>>,
    pub traffic_sessions: Option<TrafficSessionResponse>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoSelectRule {
    pub id: String,
    #[serde(rename = "type")]
    pub rule_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AutoSelectConfig {
    pub enabled: bool,
    pub scope: String,
    pub subscription_files: Vec<String>,
    pub aggregate_files: Vec<String>,
    pub site_mode: String,
    pub site_ids: Vec<String>,
    pub rules: Vec<AutoSelectRule>,
    pub discarded_rules: Vec<AutoSelectRule>,
}

impl Default for AutoSelectConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scope: "all".to_string(),
            subscription_files: Vec::new(),
            aggregate_files: Vec::new(),
            site_mode: "none".to_string(),
            site_ids: Vec::new(),
            rules: vec![AutoSelectRule {
                id: "default_no_hk".to_string(),
                rule_type: "exclude_keyword".to_string(),
                value: "香港,HK,Hong Kong".to_string(),
            }],
            discarded_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppUpdateInfo {
    pub ok: bool,
    pub available: bool,
    pub current_version: String,
    pub latest_version: String,
    pub name: String,
    pub page_url: String,
    pub download_url: String,
    pub installer_url: String,
    pub can_self_update: bool,
    pub msg: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SwitchResponse {
    pub ok: bool,
    pub pending: bool,
    pub superseded: bool,
    pub elapsed_ms: i64,
    pub warm_hit: bool,
    pub active_node_name: String,
    pub active_node_type: String,
    pub active_node_group: String,
    pub active_node_file_name: String,
    pub msg: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActionResponse {
    pub ok: bool,
    pub pending: bool,
    pub requires_admin: bool,
    pub restarting: bool,
    pub msg: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BasicResponse {
    pub ok: bool,
    pub msg: String,
    pub url: String,
    pub link: String,
    pub error: String,
    pub speed: i64,
    pub enabled: bool,
    pub added: Option<Vec<String>>,
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut val = bytes as f64 / 1024.0;
    let mut idx = 0;
    while val >= 1024.0 && idx < units.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 100.0 {
        format!("{val:.0} {}", units[idx])
    } else if val >= 10.0 {
        format!("{val:.1} {}", units[idx])
    } else {
        format!("{val:.2} {}", units[idx])
    }
}

pub fn format_speed(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

pub fn auto_rule_label(t: &str) -> &'static str {
    match t {
        "exclude_keyword" => "排除关键字",
        "include_region" => "仅选地区",
        "include_node" => "仅选节点",
        "include_subscription" => "仅选订阅组",
        "include_aggregate_group" => "仅选聚合组",
        "include_protocol" => "仅用协议",
        "exclude_protocol" => "排除协议",
        _ => "规则",
    }
}

pub fn filter_auto_candidates(nodes: &[GlobalNodeInfo], cfg: &AutoSelectConfig) -> Vec<GlobalNodeInfo> {
    let mut list: Vec<GlobalNodeInfo> = nodes.to_vec();
    if cfg.scope == "subscription" && !cfg.subscription_files.is_empty() {
        list.retain(|n| cfg.subscription_files.iter().any(|f| f == &n.file_name));
    } else if cfg.scope == "aggregate" && !cfg.aggregate_files.is_empty() {
        list.retain(|n| cfg.aggregate_files.iter().any(|f| f == &n.file_name));
    }

    for rule in &cfg.rules {
        let tokens: Vec<String> = rule
            .value
            .split(|c| c == ',' || c == '，' || c == '\n')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.is_empty() {
            continue;
        }
        list.retain(|n| {
            let name = n.name.to_lowercase();
            let group = n.group.to_lowercase();
            let proto = n.node_type.to_lowercase();
            let file = n.file_name.to_lowercase();
            let has = |hay: &str| tokens.iter().any(|t| hay.contains(t));
            match rule.rule_type.as_str() {
                "exclude_keyword" => !has(&name),
                "include_region" | "include_node" => has(&name),
                "include_subscription" | "include_aggregate_group" => has(&group) || has(&file),
                "include_protocol" => tokens.iter().any(|t| t == &proto),
                "exclude_protocol" => !tokens.iter().any(|t| t == &proto),
                _ => true,
            }
        });
    }

    list.sort_by_key(|n| if n.latency > 0 { n.latency } else { i64::MAX });
    list
}
