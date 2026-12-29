use crate::models::*;
use crate::ui::theme::{
    badge, glass_button, glass_segmented_tabs, glass_switch, horizontal_space_between,
    mini_chip_button, paint_qr_code, Palette,
};
use crate::ui::{ModalState, UiCommand};
use egui::{Align2, Color32, FontId, RichText, ScrollArea, TextEdit, Ui, Vec2};

pub fn render_active_modal(
    ctx: &egui::Context,
    pal: &Palette,
    modal: &mut Option<ModalState>,
    cmds: &mut Vec<UiCommand>,
) {
    let Some(state) = modal.as_mut() else {
        return;
    };

    let screen = ctx.screen_rect();
    let dim_layer = egui::LayerId::new(egui::Order::Middle, egui::Id::new("modal_backdrop"));
    ctx.layer_painter(dim_layer).rect_filled(
        screen,
        0.0,
        Color32::from_rgba_unmultiplied(0, 0, 0, if pal.is_dark { 140 } else { 85 }),
    );

    let mut close_modal = false;

    match state {
        ModalState::Share { title, text } => {
            egui::Window::new(title.as_str())
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .fixed_size(Vec2::new(400.0, 380.0))
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(6.0);
                        paint_qr_code(ui, text, 210.0);
                        ui.add_space(10.0);
                    });

                    let mut ro = text.clone();
                    ui.add(
                        TextEdit::multiline(&mut ro)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(FontId::monospace(11.0)),
                    );

                    ui.add_space(10.0);
                    if modal_footer(ui, pal, "关闭", "复制链接", true, &mut close_modal) {
                        cmds.push(UiCommand::CopyText(text.clone()));
                    }
                });
        }

        ModalState::ImportSub { input } => {
            egui::Window::new("导入订阅")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .fixed_size(Vec2::new(460.0, 230.0))
                .show(ctx, |ui| {
                    ui.add(
                        TextEdit::multiline(input)
                            .desired_rows(6)
                            .desired_width(f32::INFINITY)
                            .hint_text("https://..."),
                    );
                    ui.add_space(8.0);
                    let mut paste_clicked = false;
                    let val = input.trim().to_string();
                    horizontal_space_between(
                        ui,
                        |ui| {
                            if glass_button(ui, pal, "粘贴", false, true).clicked() {
                                paste_clicked = true;
                            }
                        },
                        |ui| {
                            if glass_button(ui, pal, "导入", true, !val.is_empty()).clicked() {
                                cmds.push(UiCommand::SubmitImportSub(val.clone()));
                                close_modal = true;
                            }
                            if glass_button(ui, pal, "取消", false, true).clicked() {
                                close_modal = true;
                            }
                        },
                    );
                    if paste_clicked {
                        if let Ok(mut cb) = arboard::Clipboard::new() {
                            if let Ok(txt) = cb.get_text() {
                                *input = txt;
                            }
                        }
                    }
                });
        }

        ModalState::AddNode { input } => {
            egui::Window::new("添加节点")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .fixed_size(Vec2::new(460.0, 230.0))
                .show(ctx, |ui| {
                    ui.add(
                        TextEdit::multiline(input)
                            .desired_rows(6)
                            .desired_width(f32::INFINITY)
                            .hint_text("vless://  hy2://  anytls://  ss://"),
                    );
                    ui.add_space(8.0);
                    let mut paste_clicked = false;
                    let val = input.trim().to_string();
                    horizontal_space_between(
                        ui,
                        |ui| {
                            if glass_button(ui, pal, "粘贴", false, true).clicked() {
                                paste_clicked = true;
                            }
                        },
                        |ui| {
                            if glass_button(ui, pal, "添加", true, !val.is_empty()).clicked() {
                                cmds.push(UiCommand::SubmitAddNode(val.clone()));
                                close_modal = true;
                            }
                            if glass_button(ui, pal, "取消", false, true).clicked() {
                                close_modal = true;
                            }
                        },
                    );
                    if paste_clicked {
                        if let Ok(mut cb) = arboard::Clipboard::new() {
                            if let Ok(txt) = cb.get_text() {
                                *input = txt;
                            }
                        }
                    }
                });
        }

        ModalState::EditSupplier {
            file_name,
            name,
            url,
            interval_str,
            loading_url,
        } => {
            egui::Window::new(format!("编辑订阅 · {name}"))
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .fixed_size(Vec2::new(460.0, 200.0))
                .show(ctx, |ui| {
                    ui.label(RichText::new("订阅链接").size(12.0).color(pal.text_muted));
                    if *loading_url {
                        ui.label(RichText::new("加载中...").color(pal.text_muted));
                    } else {
                        ui.add(
                            TextEdit::singleline(url)
                                .desired_width(f32::INFINITY)
                                .hint_text("https://..."),
                        );
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new("自动更新间隔（分钟）").size(12.0).color(pal.text_muted));
                    ui.add(TextEdit::singleline(interval_str).desired_width(120.0).hint_text("1440"));
                    ui.add_space(12.0);

                    let fn_clone = file_name.clone();
                    let url_clone = url.trim().to_string();
                    let mins = interval_str.trim().parse::<i64>().unwrap_or(0);
                    if modal_footer(
                        ui,
                        pal,
                        "取消",
                        "保存",
                        !*loading_url && !url_clone.is_empty() && mins > 0,
                        &mut close_modal,
                    ) {
                        cmds.push(UiCommand::SaveEditSupplier {
                            file_name: fn_clone,
                            url: url_clone,
                            minutes: mins,
                        });
                        close_modal = true;
                    }
                });
        }

        ModalState::Aggregate {
            editing_file,
            name,
            search,
            loading,
            sources,
            selected_keys,
        } => {
            let title = if editing_file.is_some() {
                format!("编辑聚合组 · {name}")
            } else {
                "新建聚合组".to_string()
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(true)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .default_size(Vec2::new(560.0, 480.0))
                .show(ctx, |ui| {
                    if editing_file.is_none() {
                        ui.horizontal(|ui| {
                            ui.label("名称");
                            ui.add(
                                TextEdit::singleline(name)
                                    .desired_width(240.0)
                                    .hint_text("聚合组名称"),
                            );
                        });
                        ui.add_space(6.0);
                    }
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(search)
                                .desired_width(240.0)
                                .hint_text("筛选节点"),
                        );
                        badge(
                            ui,
                            &format!("已选 {}", selected_keys.len()),
                            pal.accent_soft,
                            pal.accent,
                        );
                    });
                    ui.add_space(8.0);

                    if *loading {
                        ui.label(RichText::new("加载节点列表...").color(pal.text_muted));
                    } else {
                        let q = search.trim().to_lowercase();
                        ScrollArea::vertical()
                            .id_salt("agg_picker_scroll")
                            .max_height(320.0)
                            .show(ui, |ui| {
                                for src in sources.iter() {
                                    egui::CollapsingHeader::new(
                                        RichText::new(format!("{} ({})", src.sub_name, src.nodes.len()))
                                            .strong(),
                                    )
                                    .default_open(true)
                                    .show(ui, |ui| {
                                        for node in &src.nodes {
                                            let n_name = node
                                                .get("name")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("")
                                                .to_string();
                                            let n_type = node
                                                .get("type")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("")
                                                .to_uppercase();
                                            if !q.is_empty()
                                                && !n_name.to_lowercase().contains(&q)
                                                && !n_type.to_lowercase().contains(&q)
                                            {
                                                continue;
                                            }
                                            let key = aggregate_node_key(&src.file_name, node);
                                            let mut checked = selected_keys.contains(&key);
                                            ui.horizontal(|ui| {
                                                if ui.checkbox(&mut checked, "").changed() {
                                                    if checked {
                                                        selected_keys.insert(key);
                                                    } else {
                                                        selected_keys.remove(&key);
                                                    }
                                                }
                                                badge(ui, &n_type, pal.glass_fill, pal.text_muted);
                                                ui.label(&n_name);
                                            });
                                        }
                                    });
                                }
                            });
                    }

                    ui.add_space(10.0);
                    let can_save = !*loading
                        && !selected_keys.is_empty()
                        && (editing_file.is_some() || !name.trim().is_empty());

                    if modal_footer(ui, pal, "取消", "保存", can_save, &mut close_modal) {
                        let mut out = Vec::new();
                        for src in sources.iter() {
                            for node in &src.nodes {
                                let key = aggregate_node_key(&src.file_name, node);
                                if selected_keys.contains(&key) {
                                    out.push(node.clone());
                                }
                            }
                        }
                        cmds.push(UiCommand::SaveAggregate {
                            editing_file: editing_file.clone(),
                            name: name.trim().to_string(),
                            nodes: out,
                        });
                        close_modal = true;
                    }
                });
        }

        ModalState::Rules {
            loading,
            show_cmd,
            groups,
            selected_group_idx,
            cmd_rules,
            new_group_name,
            new_group_action,
            new_rule_type,
            new_rule_value,
            new_cmd_pattern,
            new_cmd_type,
            new_cmd_action,
        } => {
            egui::Window::new("分流与命令行规则")
                .collapsible(false)
                .resizable(true)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .default_size(Vec2::new(660.0, 500.0))
                .show(ctx, |ui| {
                    if let Some(next) = glass_segmented_tabs(
                        ui,
                        "rules_modal_tabs",
                        pal,
                        *show_cmd,
                        &[(false, "分流规则组"), (true, "命令行规则")],
                        30.0,
                    ) {
                        *show_cmd = next;
                    }
                    ui.add_space(8.0);

                    if *loading {
                        ui.label(RichText::new("加载规则...").color(pal.text_muted));
                    } else if !*show_cmd {
                        ui.horizontal(|ui| {
                            ui.add(
                                TextEdit::singleline(new_group_name)
                                    .desired_width(150.0)
                                    .hint_text("新规则组名称"),
                            );
                            egui::ComboBox::from_id_salt("new_grp_act")
                                .selected_text(new_group_action.as_str())
                                .show_ui(ui, |ui| {
                                    for a in ["proxy", "direct", "reject"] {
                                        ui.selectable_value(new_group_action, a.to_string(), a);
                                    }
                                });
                            if glass_button(ui, pal, "新建组", false, !new_group_name.trim().is_empty()).clicked() {
                                let name = new_group_name.trim().to_string();
                                let id = format!(
                                    "grp_{}",
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis())
                                        .unwrap_or(0)
                                );
                                groups.push(RuleGroup {
                                    id,
                                    name,
                                    action: new_group_action.clone(),
                                    rules: Vec::new(),
                                });
                                *selected_group_idx = groups.len().saturating_sub(1);
                                new_group_name.clear();
                            }
                            if glass_button(ui, pal, "恢复默认", false, true).clicked() {
                                cmds.push(UiCommand::ResetDefaultRules);
                            }
                        });

                        ui.add_space(8.0);
                        ui.horizontal_top(|ui| {
                            ui.vertical(|ui| {
                                ui.set_width(170.0);
                                ScrollArea::vertical()
                                    .id_salt("rule_groups_list")
                                    .max_height(310.0)
                                    .show(ui, |ui| {
                                        let mut remove_grp: Option<usize> = None;
                                        for (idx, g) in groups.iter().enumerate() {
                                            let active = idx == *selected_group_idx;
                                            ui.horizontal(|ui| {
                                                if ui
                                                    .selectable_label(
                                                        active,
                                                        format!("{} ({})", g.name, g.rules.len()),
                                                    )
                                                    .clicked()
                                                {
                                                    *selected_group_idx = idx;
                                                }
                                                if mini_chip_button(ui, pal, "×", Some(pal.err)).clicked() {
                                                    remove_grp = Some(idx);
                                                }
                                            });
                                        }
                                        if let Some(idx) = remove_grp {
                                            groups.remove(idx);
                                            if *selected_group_idx >= groups.len() {
                                                *selected_group_idx = groups.len().saturating_sub(1);
                                            }
                                        }
                                    });
                            });

                            ui.separator();

                            ui.vertical(|ui| {
                                if let Some(grp) = groups.get_mut(*selected_group_idx) {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&grp.name).strong());
                                        egui::ComboBox::from_id_salt("sel_grp_act")
                                            .selected_text(grp.action.as_str())
                                            .show_ui(ui, |ui| {
                                                for a in ["proxy", "direct", "reject"] {
                                                    ui.selectable_value(&mut grp.action, a.to_string(), a);
                                                }
                                            });
                                    });
                                    ui.add_space(6.0);
                                    ui.horizontal(|ui| {
                                        egui::ComboBox::from_id_salt("new_rule_t")
                                            .selected_text(new_rule_type.as_str())
                                            .show_ui(ui, |ui| {
                                                for t in [
                                                    "domain_suffix",
                                                    "domain",
                                                    "domain_keyword",
                                                    "ip_cidr",
                                                    "process_name",
                                                ] {
                                                    ui.selectable_value(new_rule_type, t.to_string(), t);
                                                }
                                            });
                                        ui.add(
                                            TextEdit::singleline(new_rule_value)
                                                .desired_width(180.0)
                                                .hint_text("example.com / 10.0.0.0/8"),
                                        );
                                        if glass_button(ui, pal, "添加", true, !new_rule_value.trim().is_empty()).clicked() {
                                            grp.rules.push(CustomRule {
                                                rule_type: new_rule_type.clone(),
                                                value: new_rule_value.trim().to_string(),
                                                action: String::new(),
                                            });
                                            new_rule_value.clear();
                                        }
                                    });
                                    ui.add_space(6.0);
                                    ScrollArea::vertical()
                                        .id_salt("rule_items_scroll")
                                        .max_height(250.0)
                                        .show(ui, |ui| {
                                            let mut del_r: Option<usize> = None;
                                            for (ridx, rule) in grp.rules.iter().enumerate() {
                                                ui.horizontal(|ui| {
                                                    badge(ui, &rule.rule_type, pal.glass_fill, pal.text_muted);
                                                    ui.label(
                                                        RichText::new(&rule.value)
                                                            .font(FontId::monospace(12.0)),
                                                    );
                                                    if mini_chip_button(ui, pal, "删", Some(pal.err)).clicked() {
                                                        del_r = Some(ridx);
                                                    }
                                                });
                                            }
                                            if let Some(ridx) = del_r {
                                                grp.rules.remove(ridx);
                                            }
                                        });
                                }
                            });
                        });
                    } else {
                        ui.horizontal(|ui| {
                            ui.add(
                                TextEdit::singleline(new_cmd_pattern)
                                    .desired_width(220.0)
                                    .hint_text("curl / git.exe"),
                            );
                            egui::ComboBox::from_id_salt("cmd_rule_type")
                                .selected_text(new_cmd_type.as_str())
                                .show_ui(ui, |ui| {
                                    for t in ["prefix", "exact"] {
                                        ui.selectable_value(new_cmd_type, t.to_string(), t);
                                    }
                                });
                            egui::ComboBox::from_id_salt("cmd_rule_act")
                                .selected_text(new_cmd_action.as_str())
                                .show_ui(ui, |ui| {
                                    for a in ["proxy", "direct", "reject"] {
                                        ui.selectable_value(new_cmd_action, a.to_string(), a);
                                    }
                                });
                            if glass_button(ui, pal, "添加", true, !new_cmd_pattern.trim().is_empty()).clicked() {
                                cmd_rules.push(CmdRule {
                                    pattern: new_cmd_pattern.trim().to_string(),
                                    rule_type: new_cmd_type.clone(),
                                    action: new_cmd_action.clone(),
                                });
                                new_cmd_pattern.clear();
                            }
                        });
                        ui.add_space(8.0);
                        ScrollArea::vertical()
                            .id_salt("cmd_rules_scroll")
                            .max_height(320.0)
                            .show(ui, |ui| {
                                let mut del_idx: Option<usize> = None;
                                for (idx, r) in cmd_rules.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        badge(ui, &r.rule_type, pal.glass_fill, pal.text_muted);
                                        badge(ui, &r.action, pal.accent_soft, pal.accent);
                                        ui.label(RichText::new(&r.pattern).font(FontId::monospace(12.0)));
                                        if mini_chip_button(ui, pal, "删", Some(pal.err)).clicked() {
                                            del_idx = Some(idx);
                                        }
                                    });
                                }
                                if let Some(idx) = del_idx {
                                    cmd_rules.remove(idx);
                                }
                            });
                    }

                    ui.add_space(10.0);
                    let groups_clone = groups.clone();
                    let cmd_clone = cmd_rules.clone();
                    if modal_footer(ui, pal, "取消", "保存并应用", !*loading, &mut close_modal) {
                        cmds.push(UiCommand::SaveAllRules {
                            groups: groups_clone,
                            cmd_rules: cmd_clone,
                        });
                        close_modal = true;
                    }
                });
        }

        ModalState::Dns {
            loading,
            config,
            new_srv_name,
            new_srv_addr,
            new_rule_type,
            new_rule_value,
            new_rule_server,
        } => {
            egui::Window::new("DNS 规则")
                .collapsible(false)
                .resizable(true)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .default_size(Vec2::new(600.0, 480.0))
                .show(ctx, |ui| {
                    if *loading {
                        ui.label(RichText::new("加载 DNS 配置...").color(pal.text_muted));
                    } else {
                        ScrollArea::vertical()
                            .id_salt("dns_modal_scroll")
                            .max_height(380.0)
                            .show(ui, |ui| {
                                horizontal_space_between(
                                    ui,
                                    |ui| {
                                        ui.label("自动覆盖系统 DNS");
                                    },
                                    |ui| {
                                        if glass_switch(ui, "dns_auto_sw", pal, config.auto_overwrite, true).clicked() {
                                            config.auto_overwrite = !config.auto_overwrite;
                                        }
                                    },
                                );
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    ui.label("默认服务器");
                                    egui::ComboBox::from_id_salt("dns_def_srv")
                                        .selected_text(
                                            config
                                                .servers
                                                .iter()
                                                .find(|s| s.id == config.default)
                                                .map(|s| s.name.as_str())
                                                .unwrap_or(config.default.as_str()),
                                        )
                                        .show_ui(ui, |ui| {
                                            for s in &config.servers {
                                                ui.selectable_value(&mut config.default, s.id.clone(), &s.name);
                                            }
                                        });
                                });

                                ui.add_space(10.0);
                                ui.label(RichText::new("DNS 服务器").strong());
                                ui.horizontal(|ui| {
                                    ui.add(TextEdit::singleline(new_srv_name).desired_width(120.0).hint_text("名称"));
                                    ui.add(TextEdit::singleline(new_srv_addr).desired_width(180.0).hint_text("8.8.8.8:53"));
                                    if glass_button(
                                        ui,
                                        pal,
                                        "添加",
                                        true,
                                        !new_srv_name.trim().is_empty() && !new_srv_addr.trim().is_empty(),
                                    )
                                    .clicked()
                                    {
                                        let id = format!(
                                            "dns_{}",
                                            std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| d.as_millis())
                                                .unwrap_or(0)
                                        );
                                        config.servers.push(DNSServer {
                                            id,
                                            name: new_srv_name.trim().to_string(),
                                            address: new_srv_addr.trim().to_string(),
                                            server_type: "udp".to_string(),
                                        });
                                        new_srv_name.clear();
                                        new_srv_addr.clear();
                                    }
                                });
                                let mut del_s: Option<usize> = None;
                                for (idx, s) in config.servers.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        ui.label(&s.name);
                                        ui.label(RichText::new(&s.address).font(FontId::monospace(11.5)).color(pal.text_muted));
                                        if mini_chip_button(ui, pal, "删", Some(pal.err)).clicked() {
                                            del_s = Some(idx);
                                        }
                                    });
                                }
                                if let Some(idx) = del_s {
                                    config.servers.remove(idx);
                                }

                                ui.add_space(10.0);
                                ui.label(RichText::new("域名路由规则").strong());
                                ui.horizontal(|ui| {
                                    egui::ComboBox::from_id_salt("dns_r_type")
                                        .selected_text(new_rule_type.as_str())
                                        .show_ui(ui, |ui| {
                                            for t in ["domain_suffix", "domain", "domain_keyword"] {
                                                ui.selectable_value(new_rule_type, t.to_string(), t);
                                            }
                                        });
                                    ui.add(TextEdit::singleline(new_rule_value).desired_width(150.0).hint_text("example.com"));
                                    egui::ComboBox::from_id_salt("dns_r_srv")
                                        .selected_text(
                                            config
                                                .servers
                                                .iter()
                                                .find(|s| s.id == *new_rule_server)
                                                .map(|s| s.name.as_str())
                                                .unwrap_or("选择服务器"),
                                        )
                                        .show_ui(ui, |ui| {
                                            for s in &config.servers {
                                                ui.selectable_value(new_rule_server, s.id.clone(), &s.name);
                                            }
                                        });
                                    if glass_button(
                                        ui,
                                        pal,
                                        "添加",
                                        true,
                                        !new_rule_value.trim().is_empty() && !new_rule_server.is_empty(),
                                    )
                                    .clicked()
                                    {
                                        config.rules.push(DNSRule {
                                            rule_type: new_rule_type.clone(),
                                            value: new_rule_value.trim().to_string(),
                                            server_id: new_rule_server.clone(),
                                        });
                                        new_rule_value.clear();
                                    }
                                });
                                let mut del_r: Option<usize> = None;
                                for (idx, r) in config.rules.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        badge(ui, &r.rule_type, pal.glass_fill, pal.text_muted);
                                        ui.label(RichText::new(&r.value).font(FontId::monospace(11.5)));
                                        let srv_name = config
                                            .servers
                                            .iter()
                                            .find(|s| s.id == r.server_id)
                                            .map(|s| s.name.as_str())
                                            .unwrap_or(&r.server_id);
                                        badge(ui, srv_name, pal.accent_soft, pal.accent);
                                        if mini_chip_button(ui, pal, "删", Some(pal.err)).clicked() {
                                            del_r = Some(idx);
                                        }
                                    });
                                }
                                if let Some(idx) = del_r {
                                    config.rules.remove(idx);
                                }
                            });
                    }

                    ui.add_space(10.0);
                    let cfg_clone = config.clone();
                    if modal_footer(ui, pal, "取消", "保存", !*loading, &mut close_modal) {
                        cmds.push(UiCommand::SaveDnsConfig(cfg_clone));
                        close_modal = true;
                    }
                });
        }

        ModalState::Confirm {
            title,
            message,
            confirm_label,
            action,
        } => {
            egui::Window::new(title.as_str())
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .fixed_size(Vec2::new(360.0, 120.0))
                .show(ctx, |ui| {
                    ui.add_space(4.0);
                    ui.label(RichText::new(message.as_str()).size(13.0));
                    ui.add_space(14.0);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let act = action.clone();
                        if glass_button(ui, pal, confirm_label, true, true).clicked() {
                            cmds.push(UiCommand::ExecuteConfirm(act));
                            close_modal = true;
                        }
                        if glass_button(ui, pal, "取消", false, true).clicked() {
                            close_modal = true;
                        }
                    });
                });
        }

        ModalState::Update { info } => {
            egui::Window::new("版本更新")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .fixed_size(Vec2::new(380.0, 160.0))
                .show(ctx, |ui| {
                    if info.available {
                        ui.label(
                            RichText::new(format!(
                                "{}  ->  {}",
                                info.current_version, info.latest_version
                            ))
                            .font(FontId::monospace(15.0))
                            .strong(),
                        );
                    } else if !info.error.is_empty() {
                        ui.label(RichText::new(&info.error).color(pal.err));
                    } else {
                        ui.label(
                            RichText::new(if info.msg.is_empty() {
                                "当前已是最新版本"
                            } else {
                                info.msg.as_str()
                            })
                            .color(pal.ok),
                        );
                    }
                    ui.add_space(14.0);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if info.available && info.can_self_update {
                            let url = info.installer_url.clone();
                            if glass_button(ui, pal, "安装更新", true, true).clicked() {
                                cmds.push(UiCommand::InstallAppUpdate(url));
                                close_modal = true;
                            }
                        }
                        if info.available {
                            let url = if !info.download_url.is_empty() {
                                info.download_url.clone()
                            } else {
                                info.page_url.clone()
                            };
                            if glass_button(ui, pal, "打开下载页", !info.can_self_update, true).clicked() {
                                cmds.push(UiCommand::OpenUpdatePage(url));
                                close_modal = true;
                            }
                        }
                        if glass_button(ui, pal, "关闭", false, true).clicked() {
                            close_modal = true;
                        }
                    });
                });
        }
    }

    if close_modal {
        *modal = None;
    }
}

fn modal_footer(
    ui: &mut Ui,
    pal: &Palette,
    cancel_lbl: &str,
    confirm_lbl: &str,
    confirm_enabled: bool,
    close_flag: &mut bool,
) -> bool {
    let mut confirmed = false;
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        if glass_button(ui, pal, confirm_lbl, true, confirm_enabled).clicked() {
            confirmed = true;
        }
        if glass_button(ui, pal, cancel_lbl, false, true).clicked() {
            *close_flag = true;
        }
    });
    confirmed
}

pub fn aggregate_node_key(source_file: &str, node: &serde_json::Value) -> String {
    let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let server = node.get("server").and_then(|v| v.as_str()).unwrap_or("");
    let port = node.get("port").map(|v| v.to_string()).unwrap_or_default();
    let ntype = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let sf = node
        .get("sourceFile")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(source_file);
    format!("{sf}|{ntype}|{name}|{server}|{port}")
}
