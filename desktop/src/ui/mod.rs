pub mod app;
pub mod dashboard;
pub mod help;
pub mod modals;
pub mod nodes;
pub mod settings;
pub mod sitecheck;
pub mod theme;

use crate::core::ToastLevel;
use crate::models::*;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSubTab {
    Runtime,
    Preferences,
    RoutingDns,
}

#[derive(Debug, Clone)]
pub struct ToastItem {
    pub level: ToastLevel,
    pub text: String,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
pub enum ModalState {
    Share {
        title: String,
        text: String,
    },
    ImportSub {
        input: String,
    },
    AddNode {
        input: String,
    },
    EditSupplier {
        file_name: String,
        name: String,
        url: String,
        interval_str: String,
        loading_url: bool,
    },
    Aggregate {
        editing_file: Option<String>,
        name: String,
        search: String,
        loading: bool,
        sources: Vec<SubGroupWithNodes>,
        selected_keys: std::collections::HashSet<String>,
    },
    Rules {
        loading: bool,
        show_cmd: bool,
        groups: Vec<RuleGroup>,
        selected_group_idx: usize,
        cmd_rules: Vec<CmdRule>,
        new_group_name: String,
        new_group_action: String,
        new_rule_type: String,
        new_rule_value: String,
        new_cmd_pattern: String,
        new_cmd_type: String,
        new_cmd_action: String,
    },
    Dns {
        loading: bool,
        config: DNSConfig,
        new_srv_name: String,
        new_srv_addr: String,
        new_rule_type: String,
        new_rule_value: String,
        new_rule_server: String,
    },
    Confirm {
        title: String,
        message: String,
        confirm_label: String,
        action: ConfirmAction,
    },
    Update {
        info: AppUpdateInfo,
    },
}

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    DeleteNode { file_name: String, sub_index: i32 },
    RemoveAggNode { file_name: String, sub_index: i32 },
    DeleteSupplier { file_name: String },
    DeleteAggregate { file_name: String },
    DeleteSiteTarget { id: String },
}

#[derive(Debug, Clone)]
pub enum UiCommand {
    SetPreset(NetworkPreset),
    ToggleAction { kind: &'static str, enable: bool },
    SwitchNode(GlobalNodeInfo),
    SetDirectNode,
    RefreshAll,
    TestAllLatency,
    TestSingleLatency { file_name: String, sub_index: i32, active: bool },
    SpeedtestNode { file_name: String, sub_index: i32, active: bool },
    PrewarmGroup(String),
    ShareNode { file_name: String, sub_index: i32, name: String },
    ShareSupplier { file_name: String, name: String },
    UpdateSupplier(String),
    OpenImportSub,
    SubmitImportSub(String),
    OpenAddNode,
    SubmitAddNode(String),
    OpenEditSupplier(SupplierInfo),
    SaveEditSupplier { file_name: String, url: String, minutes: i64 },
    OpenAggregateNew,
    OpenAggregateEdit(AggregateGroup),
    SaveAggregate { editing_file: Option<String>, name: String, nodes: Vec<serde_json::Value> },
    AskConfirm { title: String, message: String, confirm_label: String, action: ConfirmAction },
    ExecuteConfirm(ConfirmAction),
    SaveAutoConfig(AutoSelectConfig),
    RunAutoSelectBest,
    RefreshStats,
    ClearLogs,
    TogglePrivacy,
    RunSiteTestAll,
    RunSiteTestSingle(String),
    AddSiteTarget { name: String, category: String, url: String },
    SaveSystemConfig(SystemConfig),
    RestartApp { as_admin: bool },
    OpenRulesModal,
    SaveAllRules { groups: Vec<RuleGroup>, cmd_rules: Vec<CmdRule> },
    ResetDefaultRules,
    SniffDirectDomains,
    OpenDnsModal,
    SaveDnsConfig(DNSConfig),
    CheckAppUpdate,
    InstallAppUpdate(String),
    OpenUpdatePage(String),
    CopyText(String),
    Toast(ToastLevel, String),
}
