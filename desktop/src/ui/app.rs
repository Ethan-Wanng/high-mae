use crate::core::{
    apply_dwm_window_style, focus_existing_wing_window, is_windows_light_theme,
    relaunch_current_app, url_encode, CoreEvent, CoreManager, ToastLevel,
};
use crate::models::*;
use crate::tray::{NativeTray, TrayAction};
use crate::ui::dashboard::render_dashboard_tab;
use crate::ui::help::render_help_tab;
use crate::ui::modals::{aggregate_node_key, render_active_modal};
use crate::ui::nodes::{render_nodes_tab, NodesViewContext, NodesViewState};
use crate::ui::settings::{render_settings_tab, SettingsViewState};
use crate::ui::sitecheck::{render_sitecheck_tab, SiteCheckViewState};
use crate::ui::theme::{
    apply_egui_visuals, badge, glass_button, glass_segmented_tabs, horizontal_space_between,
    install_system_fonts, paint_aurora_backdrop, spotlight_card, ModeIcons, Palette, TickerBank,
};
use crate::ui::{ConfirmAction, ModalState, ToastItem, UiCommand};
use egui::{Align, Color32, CornerRadius, Layout, RichText, Stroke, Vec2};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct WingApp {
    core: Arc<CoreManager>,
    tx: Sender<CoreEvent>,
    rx: Receiver<CoreEvent>,
    tray: Option<NativeTray>,
    icons: ModeIcons,
    quit_requested: Arc<AtomicBool>,

    active_tab: MainTab,
    status: WingStatus,
    config: SystemConfig,
    nodes: Vec<GlobalNodeInfo>,
    suppliers: Vec<SupplierInfo>,
    aggregates: Vec<AggregateGroup>,
    auto_config: AutoSelectConfig,
    site_targets: Vec<SiteTestTarget>,
    site_results: HashMap<String, SiteTestResult>,
    stats: StatsPayload,
    node_traffic: Vec<NodeTrafficStats>,
    privacy_mode: bool,

    nodes_state: NodesViewState,
    sitecheck_state: SiteCheckViewState,
    settings_state: SettingsViewState,
    modal: Option<ModalState>,
    toasts: Vec<ToastItem>,
    tickers: TickerBank,

    last_switch_badge: Option<(i64, bool, Instant)>,
    testing_all: bool,
    site_testing: bool,
    testing_nodes: HashSet<(String, i32)>,
    speedtesting_nodes: HashSet<(String, i32)>,
    updating_supplier: Option<String>,

    last_stats_poll: Instant,
    last_visual_key: Option<(bool, NetworkPreset)>,
    dwm_applied: bool,
    window_visible: bool,
}

impl WingApp {
    pub fn new(cc: &eframe::CreationContext<'_>, core: Arc<CoreManager>) -> Self {
        install_system_fonts(&cc.egui_ctx);
        let icons = ModeIcons::load(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let quit_requested = Arc::new(AtomicBool::new(false));

        core.spawn_sse_loop(tx.clone(), cc.egui_ctx.clone());

        let tray = NativeTray::new();
        spawn_tray_event_bridges(
            Arc::clone(&core),
            tx.clone(),
            cc.egui_ctx.clone(),
            Arc::clone(&quit_requested),
        );

        let app = Self {
            core,
            tx,
            rx,
            tray,
            icons,
            quit_requested,
            active_tab: MainTab::Nodes,
            status: WingStatus {
                version: "1.0.8".to_string(),
                mode: "Rule".to_string(),
                ..Default::default()
            },
            config: SystemConfig::default(),
            nodes: Vec::new(),
            suppliers: Vec::new(),
            aggregates: Vec::new(),
            auto_config: AutoSelectConfig::default(),
            site_targets: Vec::new(),
            site_results: HashMap::new(),
            stats: StatsPayload::default(),
            node_traffic: Vec::new(),
            privacy_mode: false,
            nodes_state: NodesViewState::default(),
            sitecheck_state: SiteCheckViewState::default(),
            settings_state: SettingsViewState::default(),
            modal: None,
            toasts: Vec::new(),
            tickers: TickerBank::default(),
            last_switch_badge: None,
            testing_all: false,
            site_testing: false,
            testing_nodes: HashSet::new(),
            speedtesting_nodes: HashSet::new(),
            updating_supplier: None,
            last_stats_poll: Instant::now() - Duration::from_secs(10),
            last_visual_key: None,
            dwm_applied: false,
            window_visible: true,
        };

        app.spawn_bootstrap(&cc.egui_ctx);
        app
    }

    fn resolve_is_dark(&self) -> bool {
        match self.config.theme_mode.as_str() {
            "dark" => true,
            "light" => false,
            _ => !is_windows_light_theme(),
        }
    }

    fn current_preset(&self) -> NetworkPreset {
        NetworkPreset::from_flags(self.status.proxy, self.status.tun)
    }

    fn push_toast(&mut self, level: ToastLevel, text: impl Into<String>) {
        self.toasts.push(ToastItem {
            level,
            text: text.into(),
            created_at: Instant::now(),
        });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    fn spawn_bootstrap(&self, ctx: &egui::Context) {
        let core = Arc::clone(&self.core);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let status = core.get_json::<WingStatus>("/api/status").unwrap_or_default();
            let config = core.get_json::<SystemConfig>("/api/system_config").unwrap_or_default();
            let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
            let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
            let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
            let site_targets = core.get_json::<Vec<SiteTestTarget>>("/api/site_targets").unwrap_or_default();

            let auto_config = core
                .get_json::<serde_json::Value>("/api/auto_select_config")
                .ok()
                .and_then(|v| v.get("config").cloned())
                .and_then(|c| serde_json::from_value::<AutoSelectConfig>(c).ok())
                .unwrap_or_default();

            let _ = tx.send(CoreEvent::FullBootstrap {
                status,
                config,
                nodes,
                suppliers,
                aggregates,
                auto_config,
                site_targets,
            });
            ctx.request_repaint();
        });
    }

    fn spawn_refresh_nodes(&self, ctx: &egui::Context) {
        let core = Arc::clone(&self.core);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
            let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
            let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
            let _ = tx.send(CoreEvent::NodesRefreshed {
                nodes,
                suppliers,
                aggregates,
            });
            ctx.request_repaint();
        });
    }

    fn spawn_refresh_stats(&self, ctx: &egui::Context) {
        let core = Arc::clone(&self.core);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            if let Ok(stats) = core.get_json::<StatsPayload>("/api/stats") {
                let node_traffic = core
                    .get_json::<HistoryResponse>("/api/history")
                    .map(|h| h.node_traffic)
                    .unwrap_or_default();
                let _ = tx.send(CoreEvent::StatsLoaded { stats, node_traffic });
                ctx.request_repaint();
            }
        });
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                CoreEvent::Status(st) => {
                    self.status = st;
                }
                CoreEvent::Speed(tick) => {
                    self.status.speed_in = tick.speed_in;
                    self.status.speed_out = tick.speed_out;
                    self.status.connections = tick.connections;
                    self.stats.speed_in = tick.speed_in;
                    self.stats.speed_out = tick.speed_out;
                    self.stats.connections = tick.connections;
                    self.stats.total_in = tick.total_in;
                    self.stats.total_out = tick.total_out;
                }
                CoreEvent::NodeSwitched(ev) => {
                    self.status.active_node_name = ev.name.clone();
                    self.status.active_node_type = ev.node_type.clone();
                    self.status.active_node_group = ev.group.clone();
                    self.status.active_node_file_name = ev.file_name.clone();
                    for n in &mut self.nodes {
                        n.active = n.name == ev.name && n.file_name == ev.file_name;
                    }
                    self.last_switch_badge = Some((ev.elapsed_ms, ev.warm_hit, Instant::now()));
                }
                CoreEvent::NodesChanged => {
                    self.spawn_refresh_nodes(ctx);
                }
                CoreEvent::FullBootstrap {
                    status,
                    config,
                    nodes,
                    suppliers,
                    aggregates,
                    auto_config,
                    site_targets,
                } => {
                    self.status = status;
                    self.config = config;
                    self.nodes = nodes;
                    self.suppliers = suppliers;
                    self.aggregates = aggregates;
                    self.auto_config = auto_config;
                    self.site_targets = site_targets;
                }
                CoreEvent::NodesRefreshed {
                    nodes,
                    suppliers,
                    aggregates,
                } => {
                    self.nodes = nodes;
                    self.suppliers = suppliers;
                    self.aggregates = aggregates;
                    self.updating_supplier = None;
                }
                CoreEvent::SingleLatency {
                    file_name,
                    sub_index,
                    latency,
                } => {
                    self.testing_nodes.remove(&(file_name.clone(), sub_index));
                    for n in &mut self.nodes {
                        if n.file_name == file_name && n.sub_index == sub_index {
                            n.latency = latency;
                        }
                    }
                }
                CoreEvent::SingleSpeed {
                    file_name,
                    sub_index,
                    speed,
                } => {
                    self.speedtesting_nodes.remove(&(file_name.clone(), sub_index));
                    for n in &mut self.nodes {
                        if n.file_name == file_name && n.sub_index == sub_index {
                            n.speed = speed;
                        }
                    }
                }
                CoreEvent::StatsLoaded { stats, node_traffic } => {
                    self.stats = stats;
                    self.node_traffic = node_traffic;
                }
                CoreEvent::PrivacyChanged(en) => {
                    self.privacy_mode = en;
                    if en {
                        self.stats.logs = Some(Vec::new());
                    }
                }
                CoreEvent::SiteTestResults(results) => {
                    for r in results {
                        self.site_results.insert(r.id.clone(), r);
                    }
                }
                CoreEvent::SiteTargetsLoaded(targets) => {
                    self.site_targets = targets;
                }
                CoreEvent::RulesLoaded { groups, cmd_rules } => {
                    if let Some(ModalState::Rules {
                        loading,
                        groups: g,
                        cmd_rules: c,
                        selected_group_idx,
                        ..
                    }) = &mut self.modal
                    {
                        *loading = false;
                        *g = groups;
                        *c = cmd_rules;
                        *selected_group_idx = 0;
                    }
                }
                CoreEvent::DnsLoaded(dns) => {
                    if let Some(ModalState::Dns {
                        loading,
                        config,
                        new_rule_server,
                        ..
                    }) = &mut self.modal
                    {
                        *loading = false;
                        if new_rule_server.is_empty() {
                            if let Some(first) = dns.servers.first() {
                                *new_rule_server = first.id.clone();
                            }
                        }
                        *config = dns;
                    }
                }
                CoreEvent::AllSubNodesLoaded { sources, existing } => {
                    if let Some(ModalState::Aggregate {
                        loading,
                        sources: s,
                        selected_keys,
                        ..
                    }) = &mut self.modal
                    {
                        *loading = false;
                        selected_keys.clear();
                        for node in &existing {
                            let sf = node.get("sourceFile").and_then(|v| v.as_str()).unwrap_or("");
                            selected_keys.insert(aggregate_node_key(sf, node));
                        }
                        *s = sources;
                    }
                }
                CoreEvent::SupplierUrlLoaded(url) => {
                    if let Some(ModalState::EditSupplier {
                        url: target,
                        loading_url,
                        ..
                    }) = &mut self.modal
                    {
                        *target = url;
                        *loading_url = false;
                    }
                }
                CoreEvent::ShareReady { title, text } => {
                    self.modal = Some(ModalState::Share { title, text });
                }
                CoreEvent::UpdateChecked(info) => {
                    self.modal = Some(ModalState::Update { info });
                }
                CoreEvent::SwitchFinished(res) => {
                    if res.ok && !res.superseded {
                        self.status.active_node_name = res.active_node_name.clone();
                        self.status.active_node_type = res.active_node_type.clone();
                        self.status.active_node_group = res.active_node_group.clone();
                        self.status.active_node_file_name = res.active_node_file_name.clone();
                        for n in &mut self.nodes {
                            n.active = n.name == res.active_node_name
                                && n.file_name == res.active_node_file_name;
                        }
                        self.last_switch_badge = Some((res.elapsed_ms, res.warm_hit, Instant::now()));
                    } else if !res.ok && !res.msg.is_empty() {
                        self.push_toast(ToastLevel::Error, res.msg);
                    }
                }
                CoreEvent::ActionFeedback {
                    ok,
                    requires_admin,
                    msg,
                } => {
                    if !ok {
                        self.push_toast(
                            if requires_admin { ToastLevel::Warning } else { ToastLevel::Error },
                            msg,
                        );
                    } else if !msg.is_empty() {
                        self.push_toast(ToastLevel::Success, msg);
                    }
                }
                CoreEvent::Toast { level, text } => {
                    self.push_toast(level, text);
                }
                CoreEvent::TestAllFinished => {
                    self.testing_all = false;
                }
                CoreEvent::SiteTestFinished => {
                    self.site_testing = false;
                }
            }
        }
    }

    fn execute_command(&mut self, cmd: UiCommand, ctx: &egui::Context) {
        match cmd {
            UiCommand::SetPreset(preset) => {
                let (p, t) = match preset {
                    NetworkPreset::Direct => (false, false),
                    NetworkPreset::Proxy => (true, false),
                    NetworkPreset::Tun => (false, true),
                    NetworkPreset::ProxyTun => (true, true),
                };
                if t && !self.status.is_admin && !self.config.auto_restart_as_admin {
                    self.push_toast(ToastLevel::Warning, "开启 TUN 需要管理员权限");
                    return;
                }
                self.status.proxy = p;
                self.status.tun = t;
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    core.set_preset(preset);
                    if let Ok(st) = core.get_json::<WingStatus>("/api/status") {
                        let _ = tx.send(CoreEvent::Status(st));
                        ctx.request_repaint();
                    }
                });
            }

            UiCommand::ToggleAction { kind, enable } => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                let en = if enable { 1 } else { 0 };
                std::thread::spawn(move || {
                    let path = format!("/api/action?type={kind}&enable={en}");
                    match core.post_empty::<ActionResponse>(&path, 10) {
                        Ok(resp) => {
                            if resp.restarting {
                                core.graceful_shutdown();
                                std::process::exit(0);
                            }
                            if !resp.ok {
                                let _ = tx.send(CoreEvent::ActionFeedback {
                                    ok: false,
                                    requires_admin: resp.requires_admin,
                                    msg: resp.msg,
                                });
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    if let Ok(st) = core.get_json::<WingStatus>("/api/status") {
                        let _ = tx.send(CoreEvent::Status(st));
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::SwitchNode(node) => {
                self.status.active_node_name = node.name.clone();
                self.status.active_node_type = node.node_type.clone();
                self.status.active_node_group = node.group.clone();
                self.status.active_node_file_name = node.file_name.clone();
                for n in &mut self.nodes {
                    n.active = n.file_name == node.file_name && n.sub_index == node.sub_index;
                }

                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let path = format!(
                        "/api/switch?file={}&sub={}",
                        url_encode(&node.file_name),
                        node.sub_index
                    );
                    match core.post_empty::<SwitchResponse>(&path, 12) {
                        Ok(res) => {
                            let _ = tx.send(CoreEvent::SwitchFinished(res));
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: format!("切换失败: {e}"),
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::SetDirectNode => {
                self.status.active_node_name.clear();
                self.status.active_node_type.clear();
                for n in &mut self.nodes {
                    n.active = false;
                }
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let _ = core.post_void("/api/direct", 6);
                    if let Ok(st) = core.get_json::<WingStatus>("/api/status") {
                        let _ = tx.send(CoreEvent::Status(st));
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::RefreshAll => {
                self.spawn_refresh_nodes(ctx);
            }

            UiCommand::TestAllLatency => {
                if self.testing_all {
                    return;
                }
                self.testing_all = true;
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let _ = core.post_void("/api/test_all", 120);
                    let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
                    let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
                    let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
                    let _ = tx.send(CoreEvent::NodesRefreshed {
                        nodes,
                        suppliers,
                        aggregates,
                    });
                    let _ = tx.send(CoreEvent::TestAllFinished);
                    let _ = tx.send(CoreEvent::Toast {
                        level: ToastLevel::Success,
                        text: "延迟测速完成".to_string(),
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::TestSingleLatency {
                file_name,
                sub_index,
                active,
            } => {
                self.testing_nodes.insert((file_name.clone(), sub_index));
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let cur = if active { "&current=1" } else { "" };
                    let path = format!(
                        "/api/test_single?file={}&sub={}{cur}",
                        url_encode(&file_name),
                        sub_index
                    );
                    let lat = core
                        .post_empty::<serde_json::Value>(&path, 15)
                        .ok()
                        .and_then(|v| v.get("latency").and_then(|l| l.as_i64()))
                        .unwrap_or(-1);
                    let _ = tx.send(CoreEvent::SingleLatency {
                        file_name,
                        sub_index,
                        latency: lat,
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::SpeedtestNode {
                file_name,
                sub_index,
                active,
            } => {
                self.speedtesting_nodes.insert((file_name.clone(), sub_index));
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let cur = if active { "&current=1" } else { "" };
                    let path = format!(
                        "/api/speedtest?file={}&sub={}{cur}",
                        url_encode(&file_name),
                        sub_index
                    );
                    match core.post_empty::<BasicResponse>(&path, 30) {
                        Ok(res) if res.ok => {
                            let _ = tx.send(CoreEvent::SingleSpeed {
                                file_name,
                                sub_index,
                                speed: res.speed,
                            });
                        }
                        Ok(res) => {
                            let _ = tx.send(CoreEvent::SingleSpeed {
                                file_name,
                                sub_index,
                                speed: 0,
                            });
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Warning,
                                text: if res.error.is_empty() { "带宽测速失败".to_string() } else { res.error },
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::SingleSpeed {
                                file_name,
                                sub_index,
                                speed: 0,
                            });
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: format!("带宽测速失败: {e}"),
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::PrewarmGroup(file_name) => {
                let core = Arc::clone(&self.core);
                std::thread::spawn(move || {
                    let path = format!("/api/prewarm?file={}", url_encode(&file_name));
                    let _ = core.post_void(&path, 8);
                });
            }

            UiCommand::ShareNode {
                file_name,
                sub_index,
                name,
            } => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let path = format!(
                        "/api/node_link?file={}&sub={}",
                        url_encode(&file_name),
                        sub_index
                    );
                    match core.get_json::<BasicResponse>(&path) {
                        Ok(res) if res.ok && !res.link.is_empty() => {
                            let _ = tx.send(CoreEvent::ShareReady {
                                title: format!("分享 · {name}"),
                                text: res.link,
                            });
                        }
                        Ok(res) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Warning,
                                text: if res.msg.is_empty() { "导出链接失败".to_string() } else { res.msg },
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::ShareSupplier { file_name, name } => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let path = format!("/api/supplier_url?file={}", url_encode(&file_name));
                    match core.post_empty::<BasicResponse>(&path, 6) {
                        Ok(res) if res.ok && !res.url.is_empty() => {
                            let _ = tx.send(CoreEvent::ShareReady {
                                title: format!("分享订阅 · {name}"),
                                text: res.url,
                            });
                        }
                        _ => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: "读取订阅链接失败".to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::UpdateSupplier(file_name) => {
                self.updating_supplier = Some(file_name.clone());
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let path = format!("/api/update_supplier?file={}", url_encode(&file_name));
                    match core.post_empty::<BasicResponse>(&path, 45) {
                        Ok(res) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: if res.ok { ToastLevel::Success } else { ToastLevel::Error },
                                text: res.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: format!("更新订阅失败: {e}"),
                            });
                        }
                    }
                    let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
                    let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
                    let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
                    let _ = tx.send(CoreEvent::NodesRefreshed {
                        nodes,
                        suppliers,
                        aggregates,
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::OpenImportSub => {
                self.modal = Some(ModalState::ImportSub {
                    input: String::new(),
                });
            }

            UiCommand::SubmitImportSub(input) => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let body = serde_json::json!({ "input": input });
                    match core.post_json::<_, BasicResponse>("/api/import_subscription", &body, 45) {
                        Ok(res) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: if res.ok { ToastLevel::Success } else { ToastLevel::Error },
                                text: res.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: format!("导入失败: {e}"),
                            });
                        }
                    }
                    let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
                    let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
                    let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
                    let _ = tx.send(CoreEvent::NodesRefreshed {
                        nodes,
                        suppliers,
                        aggregates,
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::OpenAddNode => {
                self.modal = Some(ModalState::AddNode {
                    input: String::new(),
                });
            }

            UiCommand::SubmitAddNode(input) => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let body = serde_json::json!({ "input": input });
                    match core.post_json::<_, BasicResponse>("/api/add_node", &body, 20) {
                        Ok(res) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: if res.ok { ToastLevel::Success } else { ToastLevel::Error },
                                text: res.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: format!("添加失败: {e}"),
                            });
                        }
                    }
                    let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
                    let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
                    let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
                    let _ = tx.send(CoreEvent::NodesRefreshed {
                        nodes,
                        suppliers,
                        aggregates,
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::OpenEditSupplier(sup) => {
                let mins = if sup.update_interval_minutes > 0 {
                    sup.update_interval_minutes
                } else {
                    1440
                };
                self.modal = Some(ModalState::EditSupplier {
                    file_name: sup.file_name.clone(),
                    name: sup.name,
                    url: String::new(),
                    interval_str: mins.to_string(),
                    loading_url: true,
                });
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let path = format!("/api/supplier_url?file={}", url_encode(&sup.file_name));
                    let url = core
                        .post_empty::<BasicResponse>(&path, 6)
                        .map(|r| r.url)
                        .unwrap_or_default();
                    let _ = tx.send(CoreEvent::SupplierUrlLoaded(url));
                    ctx.request_repaint();
                });
            }

            UiCommand::SaveEditSupplier {
                file_name,
                url,
                minutes,
            } => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let path = format!("/api/edit_supplier?file={}", url_encode(&file_name));
                    let body = serde_json::json!({
                        "url": url,
                        "updateIntervalMinutes": minutes
                    });
                    match core.post_json::<_, BasicResponse>(&path, &body, 15) {
                        Ok(res) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: if res.ok { ToastLevel::Success } else { ToastLevel::Error },
                                text: res.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
                    let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
                    let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
                    let _ = tx.send(CoreEvent::NodesRefreshed {
                        nodes,
                        suppliers,
                        aggregates,
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::OpenAggregateNew => {
                self.modal = Some(ModalState::Aggregate {
                    editing_file: None,
                    name: String::new(),
                    search: String::new(),
                    loading: true,
                    sources: Vec::new(),
                    selected_keys: HashSet::new(),
                });
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let sources = core
                        .get_json::<Vec<SubGroupWithNodes>>("/api/all_nodes_all_subs")
                        .unwrap_or_default();
                    let _ = tx.send(CoreEvent::AllSubNodesLoaded {
                        sources,
                        existing: Vec::new(),
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::OpenAggregateEdit(grp) => {
                self.modal = Some(ModalState::Aggregate {
                    editing_file: Some(grp.file_name.clone()),
                    name: grp.name,
                    search: String::new(),
                    loading: true,
                    sources: Vec::new(),
                    selected_keys: HashSet::new(),
                });
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let sources = core
                        .get_json::<Vec<SubGroupWithNodes>>("/api/all_nodes_all_subs")
                        .unwrap_or_default();
                    let existing_path = format!(
                        "/api/aggregate_group_nodes?file={}",
                        url_encode(&grp.file_name)
                    );
                    let existing = core
                        .get_json::<Vec<serde_json::Value>>(&existing_path)
                        .unwrap_or_default();
                    let _ = tx.send(CoreEvent::AllSubNodesLoaded { sources, existing });
                    ctx.request_repaint();
                });
            }

            UiCommand::SaveAggregate {
                editing_file,
                name,
                nodes,
            } => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let res = if let Some(file) = editing_file {
                        let body = serde_json::json!({ "file": file, "nodes": nodes });
                        core.post_json::<_, BasicResponse>("/api/aggregate_group_set_nodes", &body, 15)
                    } else {
                        let body = serde_json::json!({ "name": name, "nodes": nodes });
                        core.post_json::<_, BasicResponse>("/api/create_aggregated_group", &body, 15)
                    };
                    match res {
                        Ok(r) if r.ok => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Success,
                                text: "聚合组已保存".to_string(),
                            });
                        }
                        Ok(r) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: if r.msg.is_empty() { "保存失败".to_string() } else { r.msg },
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
                    let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
                    let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
                    let _ = tx.send(CoreEvent::NodesRefreshed {
                        nodes,
                        suppliers,
                        aggregates,
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::AskConfirm {
                title,
                message,
                confirm_label,
                action,
            } => {
                self.modal = Some(ModalState::Confirm {
                    title,
                    message,
                    confirm_label,
                    action,
                });
            }

            UiCommand::ExecuteConfirm(action) => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    match action {
                        ConfirmAction::DeleteNode { file_name, sub_index } => {
                            let path = format!(
                                "/api/delete_node?file={}&sub={}",
                                url_encode(&file_name),
                                sub_index
                            );
                            let _ = core.post_void(&path, 10);
                        }
                        ConfirmAction::RemoveAggNode { file_name, sub_index } => {
                            let path = format!(
                                "/api/aggregate_group_remove_node?file={}&idx={}",
                                url_encode(&file_name),
                                sub_index
                            );
                            let _ = core.post_void(&path, 10);
                        }
                        ConfirmAction::DeleteSupplier { file_name } => {
                            let path = format!("/api/delete_supplier?file={}", url_encode(&file_name));
                            let _ = core.post_void(&path, 10);
                        }
                        ConfirmAction::DeleteAggregate { file_name } => {
                            let path = format!("/api/delete_aggregate_group?file={}", url_encode(&file_name));
                            let _ = core.post_void(&path, 10);
                        }
                        ConfirmAction::DeleteSiteTarget { id } => {
                            let path = format!("/api/site_targets?id={}", url_encode(&id));
                            let _ = core.delete_json::<BasicResponse>(&path);
                            if let Ok(targets) = core.get_json::<Vec<SiteTestTarget>>("/api/site_targets") {
                                let _ = tx.send(CoreEvent::SiteTargetsLoaded(targets));
                            }
                            ctx.request_repaint();
                            return;
                        }
                    }
                    let nodes = core.get_json::<Vec<GlobalNodeInfo>>("/api/nodes").unwrap_or_default();
                    let suppliers = core.get_json::<Vec<SupplierInfo>>("/api/suppliers").unwrap_or_default();
                    let aggregates = core.get_json::<Vec<AggregateGroup>>("/api/aggregate_groups").unwrap_or_default();
                    let _ = tx.send(CoreEvent::NodesRefreshed {
                        nodes,
                        suppliers,
                        aggregates,
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::SaveAutoConfig(cfg) => {
                self.auto_config = cfg.clone();
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    match core.post_json::<_, BasicResponse>("/api/auto_select_config", &cfg, 10) {
                        Ok(r) if r.ok => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Success,
                                text: "自动选择规则已保存".to_string(),
                            });
                        }
                        Ok(r) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: r.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::RunAutoSelectBest => {
                let candidates = filter_auto_candidates(&self.nodes, &self.auto_config);
                if let Some(best) = candidates.into_iter().next() {
                    self.push_toast(ToastLevel::Info, format!("已优选 {}", best.name));
                    self.execute_command(UiCommand::SwitchNode(best), ctx);
                } else {
                    self.push_toast(ToastLevel::Warning, "无匹配的可用节点");
                }
            }

            UiCommand::RefreshStats => {
                self.spawn_refresh_stats(ctx);
            }

            UiCommand::ClearLogs => {
                self.stats.logs = Some(Vec::new());
                let core = Arc::clone(&self.core);
                std::thread::spawn(move || {
                    let _ = core.post_void("/api/clear_logs", 5);
                });
            }

            UiCommand::TogglePrivacy => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    if let Ok(r) = core.post_empty::<BasicResponse>("/api/privacy", 5) {
                        let _ = tx.send(CoreEvent::PrivacyChanged(r.enabled));
                        ctx.request_repaint();
                    }
                });
            }

            UiCommand::RunSiteTestAll => {
                if self.site_testing {
                    return;
                }
                self.site_testing = true;
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    match core.post_empty::<serde_json::Value>("/api/site_test", 60) {
                        Ok(val) => {
                            if val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                                if let Some(arr) = val.get("results") {
                                    if let Ok(list) = serde_json::from_value::<Vec<SiteTestResult>>(arr.clone()) {
                                        let _ = tx.send(CoreEvent::SiteTestResults(list));
                                    }
                                }
                            } else if let Some(msg) = val.get("msg").and_then(|v| v.as_str()) {
                                let _ = tx.send(CoreEvent::Toast {
                                    level: ToastLevel::Warning,
                                    text: msg.to_string(),
                                });
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: format!("检测失败: {e}"),
                            });
                        }
                    }
                    let _ = tx.send(CoreEvent::SiteTestFinished);
                    ctx.request_repaint();
                });
            }

            UiCommand::RunSiteTestSingle(id) => {
                self.site_testing = true;
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let path = format!("/api/site_test?id={}", url_encode(&id));
                    if let Ok(val) = core.post_empty::<serde_json::Value>(&path, 30) {
                        if val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                            if let Some(arr) = val.get("results") {
                                if let Ok(list) = serde_json::from_value::<Vec<SiteTestResult>>(arr.clone()) {
                                    let _ = tx.send(CoreEvent::SiteTestResults(list));
                                }
                            }
                        } else if let Some(msg) = val.get("msg").and_then(|v| v.as_str()) {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Warning,
                                text: msg.to_string(),
                            });
                        }
                    }
                    let _ = tx.send(CoreEvent::SiteTestFinished);
                    ctx.request_repaint();
                });
            }

            UiCommand::AddSiteTarget {
                name,
                category,
                url,
            } => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let body = serde_json::json!({
                        "name": name,
                        "category": category,
                        "url": url,
                    });
                    match core.post_json::<_, BasicResponse>("/api/site_targets", &body, 10) {
                        Ok(r) if r.ok => {
                            if let Ok(list) = core.get_json::<Vec<SiteTestTarget>>("/api/site_targets") {
                                let _ = tx.send(CoreEvent::SiteTargetsLoaded(list));
                            }
                        }
                        Ok(r) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Warning,
                                text: r.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::SaveSystemConfig(next) => {
                self.config = next.clone();
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    match core.post_json::<_, BasicResponse>("/api/system_config", &next, 12) {
                        Ok(r) if r.ok => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Success,
                                text: "设置已保存".to_string(),
                            });
                        }
                        Ok(r) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: r.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::RestartApp { as_admin } => {
                let core = Arc::clone(&self.core);
                self.quit_requested.store(true, Ordering::SeqCst);
                std::thread::spawn(move || {
                    core.graceful_shutdown();
                    if relaunch_current_app(as_admin).is_ok() {
                        std::process::exit(0);
                    }
                });
            }

            UiCommand::OpenRulesModal => {
                self.modal = Some(ModalState::Rules {
                    loading: true,
                    show_cmd: false,
                    groups: Vec::new(),
                    selected_group_idx: 0,
                    cmd_rules: Vec::new(),
                    new_group_name: String::new(),
                    new_group_action: "proxy".to_string(),
                    new_rule_type: "domain_suffix".to_string(),
                    new_rule_value: String::new(),
                    new_cmd_pattern: String::new(),
                    new_cmd_type: "prefix".to_string(),
                    new_cmd_action: "proxy".to_string(),
                });
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let groups = core.get_json::<Vec<RuleGroup>>("/api/rules").unwrap_or_default();
                    let cmd_rules = core.get_json::<Vec<CmdRule>>("/api/cmd_rules").unwrap_or_default();
                    let _ = tx.send(CoreEvent::RulesLoaded { groups, cmd_rules });
                    ctx.request_repaint();
                });
            }

            UiCommand::SaveAllRules { groups, cmd_rules } => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let body = serde_json::json!({
                        "ruleGroups": groups,
                        "cmdRules": cmd_rules,
                    });
                    match core.post_json::<_, BasicResponse>("/api/rules/apply", &body, 15) {
                        Ok(r) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: if r.ok { ToastLevel::Success } else { ToastLevel::Error },
                                text: r.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::ResetDefaultRules => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let _ = core.post_void("/api/rules/reset_default", 12);
                    let groups = core.get_json::<Vec<RuleGroup>>("/api/rules").unwrap_or_default();
                    let cmd_rules = core.get_json::<Vec<CmdRule>>("/api/cmd_rules").unwrap_or_default();
                    let _ = tx.send(CoreEvent::RulesLoaded { groups, cmd_rules });
                    let _ = tx.send(CoreEvent::Toast {
                        level: ToastLevel::Success,
                        text: "已恢复默认分流规则".to_string(),
                    });
                    ctx.request_repaint();
                });
            }

            UiCommand::SniffDirectDomains => {
                self.push_toast(ToastLevel::Info, "正在嗅探直连域名...");
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    match core.post_empty::<BasicResponse>("/api/sniff_direct_domains", 45) {
                        Ok(r) if r.ok => {
                            let count = r.added.as_ref().map(|v| v.len()).unwrap_or(0);
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Success,
                                text: format!("嗅探完成，新增 {count} 条直连域名"),
                            });
                        }
                        Ok(r) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: r.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::OpenDnsModal => {
                self.modal = Some(ModalState::Dns {
                    loading: true,
                    config: DNSConfig::default(),
                    new_srv_name: String::new(),
                    new_srv_addr: String::new(),
                    new_rule_type: "domain_suffix".to_string(),
                    new_rule_value: String::new(),
                    new_rule_server: String::new(),
                });
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let dns = core.get_json::<DNSConfig>("/api/dns").unwrap_or_default();
                    let _ = tx.send(CoreEvent::DnsLoaded(dns));
                    ctx.request_repaint();
                });
            }

            UiCommand::SaveDnsConfig(cfg) => {
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    match core.post_json::<_, BasicResponse>("/api/dns", &cfg, 12) {
                        Ok(r) if r.ok => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Success,
                                text: "DNS 规则已保存".to_string(),
                            });
                        }
                        _ => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: "保存 DNS 失败".to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::CheckAppUpdate => {
                self.push_toast(ToastLevel::Info, "正在检查更新...");
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    if let Ok(info) = core.get_json::<AppUpdateInfo>("/api/app_update") {
                        let _ = tx.send(CoreEvent::UpdateChecked(info));
                        ctx.request_repaint();
                    }
                });
            }

            UiCommand::InstallAppUpdate(url) => {
                self.push_toast(ToastLevel::Info, "正在下载安装包...");
                let core = Arc::clone(&self.core);
                let tx = self.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let body = serde_json::json!({ "url": url });
                    match core.post_json::<_, BasicResponse>("/api/app_update/install", &body, 180) {
                        Ok(r) if r.ok => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Success,
                                text: "安装程序已启动".to_string(),
                            });
                        }
                        Ok(r) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: r.msg,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(CoreEvent::Toast {
                                level: ToastLevel::Error,
                                text: e,
                            });
                        }
                    }
                    ctx.request_repaint();
                });
            }

            UiCommand::OpenUpdatePage(url) => {
                let core = Arc::clone(&self.core);
                std::thread::spawn(move || {
                    let body = serde_json::json!({ "url": url });
                    let _ = core.post_json::<_, BasicResponse>("/api/app_update/open", &body, 8);
                });
            }

            UiCommand::CopyText(text) => {
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    if cb.set_text(text).is_ok() {
                        self.push_toast(ToastLevel::Success, "已复制");
                    }
                }
            }

            UiCommand::Toast(level, text) => {
                self.push_toast(level, text);
            }
        }
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui, pal: &Palette, cmds: &mut Vec<UiCommand>) {
        let preset = self.current_preset();
        let speed_in = self.tickers.smooth(ui.ctx(), "top_sin", self.status.speed_in as f64) as u64;
        let speed_out = self.tickers.smooth(ui.ctx(), "top_sout", self.status.speed_out as f64) as u64;

        let mut refresh_stats = false;
        horizontal_space_between(
            ui,
            |ui| {
                let icon_tex = self.icons.for_mode(preset, pal.is_dark);
                ui.add(egui::Image::new((icon_tex.id(), Vec2::splat(24.0))));
                ui.label(RichText::new("wing").size(16.0).strong().color(pal.text));
                badge(ui, "1.0.8", pal.accent_soft, pal.accent);
                ui.add_space(10.0);

                let nav = [
                    (MainTab::Nodes, "节点"),
                    (MainTab::Dashboard, "仪表盘"),
                    (MainTab::SiteCheck, "解锁"),
                    (MainTab::Settings, "设置"),
                    (MainTab::Help, "参考"),
                ];
                if let Some(next) = glass_segmented_tabs(ui, "main_nav_tabs", pal, self.active_tab, &nav, 34.0) {
                    self.active_tab = next;
                    if next == MainTab::Dashboard {
                        refresh_stats = true;
                    }
                }
            },
            |ui| {
                if glass_button(ui, pal, "更新", false, true).clicked() {
                    cmds.push(UiCommand::CheckAppUpdate);
                }
                ui.add_space(4.0);
                badge(
                    ui,
                    &format!("↓ {}  ↑ {}", format_speed(speed_in), format_speed(speed_out)),
                    pal.glass_fill,
                    pal.text_muted,
                );
            },
        );
        if refresh_stats {
            cmds.push(UiCommand::RefreshStats);
        }
    }

    fn render_hero_bar(&mut self, ui: &mut egui::Ui, pal: &Palette, cmds: &mut Vec<UiCommand>) {
        let preset = self.current_preset();
        let switch_badge = self.last_switch_badge.and_then(|(ms, warm, at)| {
            if at.elapsed() < Duration::from_secs(6) {
                Some((ms, warm))
            } else {
                None
            }
        });

        spotlight_card(ui, pal, false, 15, Vec2::new(14.0, 10.0), |ui| {
            ui.set_width(ui.available_width());
            horizontal_space_between(
                ui,
                |ui| {
                    let dot_col = match preset {
                        NetworkPreset::Direct => pal.text_muted,
                        _ => pal.accent,
                    };
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(9.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.5, dot_col);

                    let node_title = if self.status.active_node_name.is_empty() {
                        "未选择节点".to_string()
                    } else {
                        self.status.active_node_name.clone()
                    };
                    ui.label(RichText::new(node_title).size(14.5).strong().color(pal.text));

                    if !self.status.active_node_type.is_empty() {
                        badge(
                            ui,
                            &self.status.active_node_type.to_uppercase(),
                            pal.accent_soft,
                            pal.accent,
                        );
                    }
                    if !self.status.active_node_group.is_empty() {
                        badge(ui, &self.status.active_node_group, pal.glass_fill, pal.text_muted);
                    }
                    if let Some((ms, warm)) = switch_badge {
                        let lbl = if warm {
                            format!("⚡ {ms}ms")
                        } else {
                            format!("{ms}ms")
                        };
                        badge(ui, &lbl, pal.accent_soft, pal.ok);
                    }
                },
                |ui| {
                    let modes = [
                        (NetworkPreset::Direct, "直连"),
                        (NetworkPreset::Proxy, "代理"),
                        (NetworkPreset::Tun, "TUN"),
                        (NetworkPreset::ProxyTun, "代理+TUN"),
                    ];
                    if let Some(next) = glass_segmented_tabs(ui, "hero_mode_tabs", pal, preset, &modes, 32.0) {
                        cmds.push(UiCommand::SetPreset(next));
                    }
                },
            );
        });
    }

    fn render_toasts(&mut self, ctx: &egui::Context, pal: &Palette) {
        self.toasts.retain(|t| t.created_at.elapsed() < Duration::from_secs(4));
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::new("toast_area"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0))
            .show(ctx, |ui| {
                ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
                    for t in self.toasts.iter().rev() {
                        let col = match t.level {
                            ToastLevel::Success => pal.ok,
                            ToastLevel::Warning => pal.warn,
                            ToastLevel::Error => pal.err,
                            ToastLevel::Info => pal.accent,
                        };
                        egui::Frame::new()
                            .fill(pal.surface_elevated)
                            .stroke(Stroke::new(1.0_f32, col))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.label(RichText::new(&t.text).size(12.5).color(pal.text));
                            });
                        ui.add_space(6.0);
                    }
                });
            });
    }
}

impl eframe::App for WingApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.quit_requested.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.window_visible = false;
            return;
        }

        self.window_visible = true;
        self.drain_events(ctx);

        let is_dark = self.resolve_is_dark();
        let preset = self.current_preset();
        let pal = Palette::build(is_dark, preset);
        let visual_key = (is_dark, preset);
        if self.last_visual_key != Some(visual_key) || !self.dwm_applied {
            apply_dwm_window_style(is_dark);
            apply_egui_visuals(ctx, &pal);
            self.last_visual_key = Some(visual_key);
            self.dwm_applied = true;
        }

        if let Some(tray) = self.tray.as_mut() {
            tray.sync(
                preset,
                !is_dark,
                &self.status.active_node_name,
                &self.status.active_node_type,
            );
        }

        if self.active_tab == MainTab::Dashboard
            && self.last_stats_poll.elapsed() >= Duration::from_secs(2)
        {
            self.last_stats_poll = Instant::now();
            self.spawn_refresh_stats(ctx);
        }

        paint_aurora_backdrop(ctx, ctx.screen_rect(), &pal);

        let mut cmds = Vec::new();

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(egui::Margin::symmetric(16, 12)),
            )
            .show(ctx, |ui| {
                self.render_top_bar(ui, &pal, &mut cmds);
                ui.add_space(10.0);
                self.render_hero_bar(ui, &pal, &mut cmds);
                ui.add_space(12.0);

                match self.active_tab {
                    MainTab::Nodes => {
                        let nodes_ctx = NodesViewContext {
                            status: &self.status,
                            nodes: &self.nodes,
                            suppliers: &self.suppliers,
                            aggregates: &self.aggregates,
                            auto_config: &mut self.auto_config,
                            site_targets: &self.site_targets,
                            testing_all: self.testing_all,
                            testing_nodes: &self.testing_nodes,
                            speedtesting_nodes: &self.speedtesting_nodes,
                            updating_supplier: &self.updating_supplier,
                        };
                        render_nodes_tab(ui, &pal, &mut self.nodes_state, nodes_ctx, &mut cmds);
                    }
                    MainTab::Dashboard => {
                        render_dashboard_tab(
                            ui,
                            &pal,
                            &self.stats,
                            &self.node_traffic,
                            self.privacy_mode,
                            &mut self.tickers,
                            &mut cmds,
                        );
                    }
                    MainTab::SiteCheck => {
                        render_sitecheck_tab(
                            ui,
                            &pal,
                            &mut self.sitecheck_state,
                            &self.status,
                            &self.site_targets,
                            &self.site_results,
                            self.site_testing,
                            &mut cmds,
                        );
                    }
                    MainTab::Settings => {
                        render_settings_tab(
                            ui,
                            &pal,
                            &mut self.settings_state,
                            &self.status,
                            &self.config,
                            &mut cmds,
                        );
                    }
                    MainTab::Help => {
                        render_help_tab(ui, &pal, &self.status, &self.config, &self.core.addr);
                    }
                }
            });

        render_active_modal(ctx, &pal, &mut self.modal, &mut cmds);
        self.render_toasts(ctx, &pal);

        for cmd in cmds {
            self.execute_command(cmd, ctx);
        }

        if self.window_visible {
            let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
            if focused {
                let moving = ctx.input(|i| i.pointer.is_moving());
                let wait_ms = if moving { 16 } else { 80 };
                ctx.request_repaint_after(Duration::from_millis(wait_ms));
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.core.graceful_shutdown();
    }
}

fn spawn_tray_event_bridges(
    core: Arc<CoreManager>,
    tx: Sender<CoreEvent>,
    ctx: egui::Context,
    quit_requested: Arc<AtomicBool>,
) {
    let handle_action = move |action: TrayAction,
                              core: &Arc<CoreManager>,
                              tx: &Sender<CoreEvent>,
                              ctx: &egui::Context,
                              quit_flag: &Arc<AtomicBool>| {
        match action {
            TrayAction::ShowWindow => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                focus_existing_wing_window();
                ctx.request_repaint();
            }
            TrayAction::SetPreset(preset) => {
                let core = Arc::clone(core);
                let tx = tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    core.set_preset(preset);
                    if let Ok(st) = core.get_json::<WingStatus>("/api/status") {
                        let _ = tx.send(CoreEvent::Status(st));
                        ctx.request_repaint();
                    }
                });
            }
            TrayAction::Restart => {
                quit_flag.store(true, Ordering::SeqCst);
                core.graceful_shutdown();
                let _ = relaunch_current_app(false);
                std::process::exit(0);
            }
            TrayAction::Quit => {
                quit_flag.store(true, Ordering::SeqCst);
                core.graceful_shutdown();
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(250));
                    std::process::exit(0);
                });
            }
        }
    };

    {
        let core = Arc::clone(&core);
        let tx = tx.clone();
        let ctx = ctx.clone();
        let quit_flag = Arc::clone(&quit_requested);
        std::thread::spawn(move || {
            let receiver = tray_icon::TrayIconEvent::receiver();
            while let Ok(ev) = receiver.recv() {
                if let tray_icon::TrayIconEvent::Click {
                    button: tray_icon::MouseButton::Left,
                    button_state: tray_icon::MouseButtonState::Up,
                    ..
                } = ev
                {
                    handle_action(TrayAction::ShowWindow, &core, &tx, &ctx, &quit_flag);
                }
            }
        });
    }

    std::thread::spawn(move || {
        let receiver = muda::MenuEvent::receiver();
        while let Ok(ev) = receiver.recv() {
            let action = match ev.id.0.as_str() {
                "show" => Some(TrayAction::ShowWindow),
                "preset_direct" => Some(TrayAction::SetPreset(NetworkPreset::Direct)),
                "preset_proxy" => Some(TrayAction::SetPreset(NetworkPreset::Proxy)),
                "preset_tun" => Some(TrayAction::SetPreset(NetworkPreset::Tun)),
                "preset_proxy_tun" => Some(TrayAction::SetPreset(NetworkPreset::ProxyTun)),
                "restart" => Some(TrayAction::Restart),
                "quit" => Some(TrayAction::Quit),
                _ => None,
            };
            if let Some(a) = action {
                handle_action(a, &core, &tx, &ctx, &quit_requested);
            }
        }
    });
}
