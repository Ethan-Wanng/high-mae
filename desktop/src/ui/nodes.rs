use crate::core::ToastLevel;
use crate::models::*;
use crate::ui::theme::{
    badge, glass_button, glass_segmented_tabs, glass_switch, horizontal_space_between,
    latency_color, latency_label, mini_chip_button, spotlight_card, Palette,
};
use crate::ui::{ConfirmAction, UiCommand};
use egui::{Color32, CornerRadius, FontId, RichText, ScrollArea, Stroke, TextEdit, Ui, Vec2};

pub struct NodesViewState {
    pub source_mode: NodeSourceMode,
    pub selected_sub_file: String,
    pub selected_agg_file: String,
    pub search: String,
    pub hide_timeout: bool,
    pub new_rule_type: String,
    pub new_rule_value: String,
}

impl Default for NodesViewState {
    fn default() -> Self {
        Self {
            source_mode: NodeSourceMode::Subscription,
            selected_sub_file: String::new(),
            selected_agg_file: String::new(),
            search: String::new(),
            hide_timeout: false,
            new_rule_type: "exclude_keyword".to_string(),
            new_rule_value: String::new(),
        }
    }
}

pub struct NodesViewContext<'a> {
    pub status: &'a WingStatus,
    pub nodes: &'a [GlobalNodeInfo],
    pub suppliers: &'a [SupplierInfo],
    pub aggregates: &'a [AggregateGroup],
    pub auto_config: &'a mut AutoSelectConfig,
    pub site_targets: &'a [SiteTestTarget],
    pub testing_all: bool,
    pub testing_nodes: &'a std::collections::HashSet<(String, i32)>,
    pub speedtesting_nodes: &'a std::collections::HashSet<(String, i32)>,
    pub updating_supplier: &'a Option<String>,
}

pub fn render_nodes_tab(
    ui: &mut Ui,
    pal: &Palette,
    state: &mut NodesViewState,
    ctx: NodesViewContext<'_>,
    cmds: &mut Vec<UiCommand>,
) {
    // Auto-select first supplier/aggregate if none picked
    if state.selected_sub_file.is_empty() {
        if let Some(active) = ctx.suppliers.iter().find(|s| s.active) {
            state.selected_sub_file = active.file_name.clone();
        } else if let Some(first) = ctx.suppliers.first() {
            state.selected_sub_file = first.file_name.clone();
        }
    }
    if state.selected_agg_file.is_empty() {
        if let Some(first) = ctx.aggregates.first() {
            state.selected_agg_file = first.file_name.clone();
        }
    }

    // Top mode bar + action toolbar
        let mut prewarm_file: Option<String> = None;
        horizontal_space_between(
            ui,
            |ui| {
                let tabs = [
                    (NodeSourceMode::Subscription, "订阅组"),
                    (NodeSourceMode::Aggregate, "聚合组"),
                    (NodeSourceMode::Custom, "自定义"),
                    (NodeSourceMode::Auto, "自动选择"),
                    (NodeSourceMode::AutoNodes, "自动节点"),
                ];
                if let Some(next) = glass_segmented_tabs(
                    ui,
                    "nodes_source_tabs",
                    pal,
                    state.source_mode,
                    &tabs,
                    32.0,
                ) {
                    state.source_mode = next;
                    if next == NodeSourceMode::Subscription && !state.selected_sub_file.is_empty() {
                        prewarm_file = Some(state.selected_sub_file.clone());
                    } else if next == NodeSourceMode::Aggregate && !state.selected_agg_file.is_empty() {
                        prewarm_file = Some(state.selected_agg_file.clone());
                    }
                }
            },
            |ui| {
                if glass_button(ui, pal, "导入订阅", true, true).clicked() {
                    cmds.push(UiCommand::OpenImportSub);
                }
                if glass_button(ui, pal, "添加节点", false, true).clicked() {
                    cmds.push(UiCommand::OpenAddNode);
                }
                if glass_button(ui, pal, "新建聚合", false, true).clicked() {
                    cmds.push(UiCommand::OpenAggregateNew);
                }
                let test_label = if ctx.testing_all { "测速中..." } else { "延迟测速" };
                if glass_button(ui, pal, test_label, false, !ctx.testing_all).clicked() {
                    cmds.push(UiCommand::TestAllLatency);
                }
                if glass_button(ui, pal, "刷新", false, true).clicked() {
                    cmds.push(UiCommand::RefreshAll);
                }
            },
        );
        if let Some(f) = prewarm_file {
            cmds.push(UiCommand::PrewarmGroup(f));
        }

    ui.add_space(6.0);

    // Search & filter bar (hidden on Auto rule editor)
    if state.source_mode != NodeSourceMode::Auto {
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut state.search)
                    .desired_width(240.0)
                    .margin(egui::Margin::symmetric(10, 6))
                    .hint_text("搜索节点 / 协议"),
            );
            let hide_btn = glass_button(
                ui,
                pal,
                if state.hide_timeout { "✓ 忽略超时" } else { "忽略超时" },
                state.hide_timeout,
                true,
            );
            if hide_btn.clicked() {
                state.hide_timeout = !state.hide_timeout;
            }
            if !ctx.status.active_node_name.is_empty() {
                if glass_button(ui, pal, "切换直连", false, true).clicked() {
                    cmds.push(UiCommand::SetDirectNode);
                }
            }
            if state.source_mode == NodeSourceMode::AutoNodes {
                if glass_button(ui, pal, "立即优选", true, true).clicked() {
                    cmds.push(UiCommand::RunAutoSelectBest);
                }
            }
        });
        ui.add_space(6.0);
    }

    match state.source_mode {
        NodeSourceMode::Subscription => {
            render_subscription_split(ui, pal, state, &ctx, cmds);
        }
        NodeSourceMode::Aggregate => {
            render_aggregate_split(ui, pal, state, &ctx, cmds);
        }
        NodeSourceMode::Custom => {
            let filtered = filter_nodes(
                ctx.nodes.iter().filter(|n| n.file_name == "custom_nodes.yml"),
                &state.search,
                state.hide_timeout,
            );
            render_node_grid(ui, pal, &filtered, &ctx, false, cmds);
        }
        NodeSourceMode::Auto => {
            render_auto_select_editor(ui, pal, state, &mut ctx.auto_config.clone(), &ctx, cmds);
        }
        NodeSourceMode::AutoNodes => {
            let candidates = filter_auto_candidates(ctx.nodes, ctx.auto_config);
            let filtered = filter_nodes(candidates.iter(), &state.search, state.hide_timeout);
            render_node_grid(ui, pal, &filtered, &ctx, false, cmds);
        }
    }
}

fn render_subscription_split(
    ui: &mut Ui,
    pal: &Palette,
    state: &mut NodesViewState,
    ctx: &NodesViewContext<'_>,
    cmds: &mut Vec<UiCommand>,
) {
    let avail = ui.available_size();
    let sidebar_w = 248.0_f32.min(avail.x * 0.30);

    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(sidebar_w, avail.y),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ScrollArea::vertical()
                    .id_salt("sub_sidebar_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if ctx.suppliers.is_empty() {
                            ui.add_space(36.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("暂无订阅").color(pal.text_muted));
                            });
                            return;
                        }
                        for sup in ctx.suppliers {
                            let selected = state.selected_sub_file == sup.file_name;
                            let count = ctx
                                .nodes
                                .iter()
                                .filter(|n| n.file_name == sup.file_name)
                                .count();
                            let updating = ctx
                                .updating_supplier
                                .as_deref()
                                .map(|f| f == sup.file_name)
                                .unwrap_or(false);

                            let (resp, _) = spotlight_card(
                                ui,
                                pal,
                                selected,
                                12,
                                Vec2::new(10.0, 9.0),
                                |ui| {
                                    ui.set_width(ui.available_width());
                                    horizontal_space_between(
                                        ui,
                                        |ui| {
                                            ui.label(
                                                RichText::new(&sup.name)
                                                    .strong()
                                                    .size(13.0)
                                                    .color(pal.text),
                                            );
                                        },
                                        |ui| {
                                            badge(
                                                ui,
                                                &format!("{count}"),
                                                pal.glass_fill,
                                                pal.text_muted,
                                            );
                                        },
                                    );

                                    if let Some(tr) = &sup.traffic {
                                        if tr.total > 0 {
                                            ui.add_space(4.0);
                                            let ratio = (tr.used.max(0) as f32 / tr.total.max(1) as f32).clamp(0.0, 1.0);
                                            let (bar_rect, _) = ui.allocate_exact_size(
                                                Vec2::new(ui.available_width(), 4.0),
                                                egui::Sense::hover(),
                                            );
                                            ui.painter().rect_filled(
                                                bar_rect,
                                                CornerRadius::same(2),
                                                pal.glass_fill,
                                            );
                                            let fill_rect = egui::Rect::from_min_size(
                                                bar_rect.min,
                                                Vec2::new(bar_rect.width() * ratio, 4.0),
                                            );
                                            ui.painter().rect_filled(
                                                fill_rect,
                                                CornerRadius::same(2),
                                                pal.accent,
                                            );
                                            ui.add_space(2.0);
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} / {}",
                                                    format_bytes(tr.used.max(0) as u64),
                                                    format_bytes(tr.total.max(0) as u64)
                                                ))
                                                .size(10.5)
                                                .color(pal.text_muted),
                                            );
                                        }
                                    }

                                    ui.add_space(5.0);
                                    ui.horizontal(|ui| {
                                        let upd_txt = if updating { "更新中" } else { "更新" };
                                        if mini_chip_button(ui, pal, upd_txt, Some(pal.accent)).clicked() && !updating {
                                            cmds.push(UiCommand::UpdateSupplier(sup.file_name.clone()));
                                        }
                                        if mini_chip_button(ui, pal, "编辑", None).clicked() {
                                            cmds.push(UiCommand::OpenEditSupplier(sup.clone()));
                                        }
                                        if mini_chip_button(ui, pal, "分享", None).clicked() {
                                            cmds.push(UiCommand::ShareSupplier {
                                                file_name: sup.file_name.clone(),
                                                name: sup.name.clone(),
                                            });
                                        }
                                        if mini_chip_button(ui, pal, "删除", Some(pal.err)).clicked() {
                                            cmds.push(UiCommand::AskConfirm {
                                                title: "删除订阅组".to_string(),
                                                message: format!("删除「{}」后无法恢复。", sup.name),
                                                confirm_label: "删除".to_string(),
                                                action: ConfirmAction::DeleteSupplier {
                                                    file_name: sup.file_name.clone(),
                                                },
                                            });
                                        }
                                    });
                                },
                            );

                            if resp.interact(egui::Sense::click()).clicked() {
                                state.selected_sub_file = sup.file_name.clone();
                                cmds.push(UiCommand::PrewarmGroup(sup.file_name.clone()));
                            }
                            ui.add_space(6.0);
                        }
                    });
            },
        );

        ui.add_space(8.0);

        ui.vertical(|ui| {
            let filtered = filter_nodes(
                ctx.nodes
                    .iter()
                    .filter(|n| state.selected_sub_file.is_empty() || n.file_name == state.selected_sub_file),
                &state.search,
                state.hide_timeout,
            );
            render_node_grid(ui, pal, &filtered, ctx, false, cmds);
        });
    });
}

fn render_aggregate_split(
    ui: &mut Ui,
    pal: &Palette,
    state: &mut NodesViewState,
    ctx: &NodesViewContext<'_>,
    cmds: &mut Vec<UiCommand>,
) {
    let avail = ui.available_size();
    let sidebar_w = 248.0_f32.min(avail.x * 0.30);

    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(sidebar_w, avail.y),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ScrollArea::vertical()
                    .id_salt("agg_sidebar_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if ctx.aggregates.is_empty() {
                            ui.add_space(36.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("暂无聚合组").color(pal.text_muted));
                            });
                            return;
                        }
                        for grp in ctx.aggregates {
                            let selected = state.selected_agg_file == grp.file_name;
                            let count = ctx
                                .nodes
                                .iter()
                                .filter(|n| n.file_name == grp.file_name)
                                .count();

                            let (resp, _) = spotlight_card(
                                ui,
                                pal,
                                selected,
                                12,
                                Vec2::new(10.0, 9.0),
                                |ui| {
                                    ui.set_width(ui.available_width());
                                    horizontal_space_between(
                                        ui,
                                        |ui| {
                                            ui.label(
                                                RichText::new(&grp.name)
                                                    .strong()
                                                    .size(13.0)
                                                    .color(pal.text),
                                            );
                                        },
                                        |ui| {
                                            badge(
                                                ui,
                                                &format!("{count}"),
                                                pal.glass_fill,
                                                pal.text_muted,
                                            );
                                        },
                                    );
                                    ui.add_space(5.0);
                                    ui.horizontal(|ui| {
                                        if mini_chip_button(ui, pal, "编辑节点", Some(pal.accent)).clicked() {
                                            cmds.push(UiCommand::OpenAggregateEdit(grp.clone()));
                                        }
                                        if mini_chip_button(ui, pal, "删除", Some(pal.err)).clicked() {
                                            cmds.push(UiCommand::AskConfirm {
                                                title: "删除聚合组".to_string(),
                                                message: format!("删除聚合组「{}」后无法恢复。", grp.name),
                                                confirm_label: "删除".to_string(),
                                                action: ConfirmAction::DeleteAggregate {
                                                    file_name: grp.file_name.clone(),
                                                },
                                            });
                                        }
                                    });
                                },
                            );

                            if resp.interact(egui::Sense::click()).clicked() {
                                state.selected_agg_file = grp.file_name.clone();
                                cmds.push(UiCommand::PrewarmGroup(grp.file_name.clone()));
                            }
                            ui.add_space(6.0);
                        }
                    });
            },
        );

        ui.add_space(8.0);

        ui.vertical(|ui| {
            let filtered = filter_nodes(
                ctx.nodes
                    .iter()
                    .filter(|n| !state.selected_agg_file.is_empty() && n.file_name == state.selected_agg_file),
                &state.search,
                state.hide_timeout,
            );
            render_node_grid(ui, pal, &filtered, ctx, true, cmds);
        });
    });
}

fn filter_nodes<'a>(
    iter: impl Iterator<Item = &'a GlobalNodeInfo>,
    search: &str,
    hide_timeout: bool,
) -> Vec<GlobalNodeInfo> {
    let q = search.trim().to_lowercase();
    iter.filter(|n| {
        if hide_timeout && n.latency == -1 {
            return false;
        }
        if q.is_empty() {
            return true;
        }
        n.name.to_lowercase().contains(&q)
            || n.node_type.to_lowercase().contains(&q)
            || n.group.to_lowercase().contains(&q)
    })
    .cloned()
    .collect()
}

fn render_node_grid(
    ui: &mut Ui,
    pal: &Palette,
    nodes: &[GlobalNodeInfo],
    ctx: &NodesViewContext<'_>,
    is_aggregate: bool,
    cmds: &mut Vec<UiCommand>,
) {
    if nodes.is_empty() {
        ui.add_space(48.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("暂无节点").size(14.0).color(pal.text_muted));
        });
        return;
    }

    let avail_w = ui.available_width();
    let cols = ((avail_w + 10.0) / 260.0).floor().clamp(1.0, 4.0) as usize;
    let gap = 10.0;
    let card_w = ((avail_w - gap * (cols as f32 - 1.0)) / cols as f32).max(190.0);

    ScrollArea::vertical()
        .id_salt("nodes_grid_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for row in nodes.chunks(cols) {
                ui.horizontal(|ui| {
                    for (ci, node) in row.iter().enumerate() {
                        if ci > 0 {
                            ui.add_space(gap);
                        }
                        render_node_card(ui, pal, node, card_w, ctx, is_aggregate, cmds);
                    }
                });
                ui.add_space(gap);
            }
        });
}

fn render_node_card(
    ui: &mut Ui,
    pal: &Palette,
    node: &GlobalNodeInfo,
    width: f32,
    ctx: &NodesViewContext<'_>,
    is_aggregate: bool,
    cmds: &mut Vec<UiCommand>,
) {
    let is_active = node.active
        || (!ctx.status.active_node_name.is_empty()
            && ctx.status.active_node_name == node.name
            && (ctx.status.active_node_file_name.is_empty()
                || ctx.status.active_node_file_name == node.file_name));

    let key = (node.file_name.clone(), node.sub_index);
    let is_testing = ctx.testing_nodes.contains(&key);
    let is_speedtesting = ctx.speedtesting_nodes.contains(&key);

    let mut action_clicked = false;

    let (card_resp, _) = spotlight_card(ui, pal, is_active, 13, Vec2::new(11.0, 10.0), |ui| {
        ui.set_width(width - 22.0);
        ui.set_min_height(86.0);

        // Top meta row: protocol badge + latency pill
        horizontal_space_between(
            ui,
            |ui| {
                if is_active {
                    let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 3.5, pal.accent);
                }
                let proto = if node.node_type.is_empty() {
                    "NODE".to_string()
                } else {
                    node.node_type.to_uppercase()
                };
                badge(
                    ui,
                    &proto,
                    if is_active { pal.accent_soft } else { pal.glass_fill },
                    if is_active { pal.accent } else { pal.text_muted },
                );
            },
            |ui| {
                let lat_text = if is_testing {
                    "...".to_string()
                } else {
                    latency_label(node.latency)
                };
                let lat_col = if is_testing {
                    pal.accent
                } else {
                    latency_color(node.latency, pal)
                };
                if mini_chip_button(ui, pal, &lat_text, Some(lat_col)).clicked() {
                    action_clicked = true;
                    cmds.push(UiCommand::TestSingleLatency {
                        file_name: node.file_name.clone(),
                        sub_index: node.sub_index,
                        active: is_active,
                    });
                }
            },
        );

        ui.add_space(6.0);

        // Node title
        let name_resp = ui.add(
            egui::Label::new(
                RichText::new(&node.name)
                    .size(13.5)
                    .strong()
                    .color(pal.text),
            )
            .truncate(),
        );
        name_resp.on_hover_text(&node.name);

        ui.add_space(6.0);

        // Bottom row: speed badge + actions
        horizontal_space_between(
            ui,
            |ui| {
                if node.speed > 0 {
                    badge(
                        ui,
                        &format_speed(node.speed as u64),
                        pal.glass_fill,
                        pal.ok,
                    );
                }
            },
            |ui| {
                let del_label = if is_aggregate { "移除" } else { "删除" };
                if mini_chip_button(ui, pal, del_label, Some(pal.err)).clicked() {
                    action_clicked = true;
                    let action = if is_aggregate {
                        ConfirmAction::RemoveAggNode {
                            file_name: node.file_name.clone(),
                            sub_index: node.sub_index,
                        }
                    } else {
                        ConfirmAction::DeleteNode {
                            file_name: node.file_name.clone(),
                            sub_index: node.sub_index,
                        }
                    };
                    cmds.push(UiCommand::AskConfirm {
                        title: if is_aggregate { "移出聚合组".to_string() } else { "删除节点".to_string() },
                        message: format!("确定{}节点「{}」？", del_label, node.name),
                        confirm_label: del_label.to_string(),
                        action,
                    });
                }
                if mini_chip_button(ui, pal, "分享", None).clicked() {
                    action_clicked = true;
                    cmds.push(UiCommand::ShareNode {
                        file_name: node.file_name.clone(),
                        sub_index: node.sub_index,
                        name: node.name.clone(),
                    });
                }
                let spd_txt = if is_speedtesting { "测速中" } else { "带宽" };
                if mini_chip_button(ui, pal, spd_txt, None).clicked() && !is_speedtesting {
                    action_clicked = true;
                    cmds.push(UiCommand::SpeedtestNode {
                        file_name: node.file_name.clone(),
                        sub_index: node.sub_index,
                        active: is_active,
                    });
                }
            },
        );
    });

    if !action_clicked {
        let click = ui.interact(
            card_resp.rect,
            ui.make_persistent_id(("node_card", &node.file_name, node.sub_index)),
            egui::Sense::click(),
        );
        if click.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if click.clicked() {
            cmds.push(UiCommand::SwitchNode(node.clone()));
        }
    }
}

fn render_auto_select_editor(
    ui: &mut Ui,
    pal: &Palette,
    state: &mut NodesViewState,
    draft: &mut AutoSelectConfig,
    ctx: &NodesViewContext<'_>,
    cmds: &mut Vec<UiCommand>,
) {
    let mut changed = false;

    ScrollArea::vertical()
        .id_salt("auto_select_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            spotlight_card(ui, pal, false, 14, Vec2::new(14.0, 12.0), |ui| {
                ui.set_width(ui.available_width());
                let mut save_clicked = false;
                let mut run_best = false;
                horizontal_space_between(
                    ui,
                    |ui| {
                        ui.label(RichText::new("自动选择").strong().size(14.0));
                        if glass_switch(ui, "auto_enabled_sw", pal, draft.enabled, true).clicked() {
                            draft.enabled = !draft.enabled;
                            changed = true;
                        }
                    },
                    |ui| {
                        if glass_button(ui, pal, "立即优选", true, true).clicked() {
                            run_best = true;
                        }
                        if glass_button(ui, pal, "保存配置", false, true).clicked() {
                            save_clicked = true;
                        }
                    },
                );
                if run_best {
                    cmds.push(UiCommand::RunAutoSelectBest);
                }
                if save_clicked {
                    cmds.push(UiCommand::SaveAutoConfig(draft.clone()));
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("节点范围").color(pal.text_muted));
                    let scope_val = match draft.scope.as_str() {
                        "subscription" => 1,
                        "aggregate" => 2,
                        _ => 0,
                    };
                    if let Some(next) = glass_segmented_tabs(
                        ui,
                        "auto_scope_tabs",
                        pal,
                        scope_val,
                        &[(0, "全部"), (1, "订阅组"), (2, "聚合组")],
                        28.0,
                    ) {
                        draft.scope = match next {
                            1 => "subscription".to_string(),
                            2 => "aggregate".to_string(),
                            _ => "all".to_string(),
                        };
                        changed = true;
                    }
                });

                if draft.scope == "subscription" {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        for sup in ctx.suppliers {
                            let has = draft.subscription_files.contains(&sup.file_name);
                            if glass_button(ui, pal, &sup.name, has, true).clicked() {
                                if has {
                                    draft.subscription_files.retain(|f| f != &sup.file_name);
                                } else {
                                    draft.subscription_files.push(sup.file_name.clone());
                                }
                                changed = true;
                            }
                        }
                    });
                } else if draft.scope == "aggregate" {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        for grp in ctx.aggregates {
                            let has = draft.aggregate_files.contains(&grp.file_name);
                            if glass_button(ui, pal, &grp.name, has, true).clicked() {
                                if has {
                                    draft.aggregate_files.retain(|f| f != &grp.file_name);
                                } else {
                                    draft.aggregate_files.push(grp.file_name.clone());
                                }
                                changed = true;
                            }
                        }
                    });
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("网站解锁").color(pal.text_muted));
                    let mode_val = match draft.site_mode.as_str() {
                        "any" => 1,
                        "all" => 2,
                        _ => 0,
                    };
                    if let Some(next) = glass_segmented_tabs(
                        ui,
                        "auto_site_mode_tabs",
                        pal,
                        mode_val,
                        &[(0, "不限"), (1, "任一通过"), (2, "全部通过")],
                        28.0,
                    ) {
                        draft.site_mode = match next {
                            1 => "any".to_string(),
                            2 => "all".to_string(),
                            _ => "none".to_string(),
                        };
                        changed = true;
                    }
                });

                if draft.site_mode != "none" {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        for target in ctx.site_targets {
                            let has = draft.site_ids.contains(&target.id);
                            if glass_button(ui, pal, &target.name, has, true).clicked() {
                                if has {
                                    draft.site_ids.retain(|id| id != &target.id);
                                } else {
                                    draft.site_ids.push(target.id.clone());
                                }
                                changed = true;
                            }
                        }
                    });
                }
            });

            ui.add_space(10.0);

            // Filter rules card
            spotlight_card(ui, pal, false, 14, Vec2::new(14.0, 12.0), |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("筛选规则").strong().size(14.0));
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("auto_rule_type_combo")
                        .selected_text(auto_rule_label(&state.new_rule_type))
                        .show_ui(ui, |ui| {
                            for kind in [
                                "exclude_keyword",
                                "include_region",
                                "include_node",
                                "include_subscription",
                                "include_aggregate_group",
                                "include_protocol",
                                "exclude_protocol",
                            ] {
                                ui.selectable_value(
                                    &mut state.new_rule_type,
                                    kind.to_string(),
                                    auto_rule_label(kind),
                                );
                            }
                        });
                    ui.add(
                        TextEdit::singleline(&mut state.new_rule_value)
                            .desired_width(240.0)
                            .hint_text("逗号分隔关键字"),
                    );
                    if glass_button(ui, pal, "添加", true, true).clicked() {
                        let val = state.new_rule_value.trim().to_string();
                        if val.is_empty() {
                            cmds.push(UiCommand::Toast(ToastLevel::Warning, "请输入规则值".to_string()));
                        } else {
                            let id = format!(
                                "rule_{}",
                                std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis())
                                    .unwrap_or(0)
                            );
                            draft.rules.push(AutoSelectRule {
                                id,
                                rule_type: state.new_rule_type.clone(),
                                value: val,
                            });
                            state.new_rule_value.clear();
                            changed = true;
                        }
                    }
                });

                ui.add_space(8.0);
                let mut remove_idx: Option<usize> = None;
                for (idx, rule) in draft.rules.iter().enumerate() {
                    ui.horizontal(|ui| {
                        badge(ui, auto_rule_label(&rule.rule_type), pal.accent_soft, pal.accent);
                        ui.label(&rule.value);
                        if mini_chip_button(ui, pal, "移除", Some(pal.err)).clicked() {
                            remove_idx = Some(idx);
                        }
                    });
                }
                if let Some(idx) = remove_idx {
                    let removed = draft.rules.remove(idx);
                    draft.discarded_rules.push(removed);
                    changed = true;
                }

                if !draft.discarded_rules.is_empty() {
                    ui.add_space(10.0);
                    ui.label(RichText::new("已停用").size(12.0).color(pal.text_muted));
                    let mut restore_idx: Option<usize> = None;
                    for (idx, rule) in draft.discarded_rules.iter().enumerate() {
                        ui.horizontal(|ui| {
                            badge(ui, auto_rule_label(&rule.rule_type), pal.glass_fill, pal.text_muted);
                            ui.label(RichText::new(&rule.value).color(pal.text_muted));
                            if mini_chip_button(ui, pal, "恢复", Some(pal.accent)).clicked() {
                                restore_idx = Some(idx);
                            }
                        });
                    }
                    if let Some(idx) = restore_idx {
                        let restored = draft.discarded_rules.remove(idx);
                        draft.rules.push(restored);
                        changed = true;
                    }
                }

                ui.add_space(8.0);
                let matched = filter_auto_candidates(ctx.nodes, draft).len();
                ui.label(
                    RichText::new(format!("当前匹配 {matched} 个节点"))
                        .font(FontId::proportional(12.0))
                        .color(pal.text_muted),
                );
            });
        });

    if changed {
        cmds.push(UiCommand::SaveAutoConfig(draft.clone()));
    }
}

#[allow(dead_code)]
fn _unused_imports_guard(_: Color32, _: Stroke) {}
