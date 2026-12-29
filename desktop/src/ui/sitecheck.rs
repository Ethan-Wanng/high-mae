use crate::core::ToastLevel;
use crate::models::*;
use crate::ui::theme::{
    badge, glass_button, horizontal_space_between, mini_chip_button, spotlight_card, Palette,
};
use crate::ui::{ConfirmAction, UiCommand};
use egui::{FontId, RichText, ScrollArea, TextEdit, Ui, Vec2};
use std::collections::HashMap;

#[derive(Default)]
pub struct SiteCheckViewState {
    pub show_add: bool,
    pub new_name: String,
    pub new_category: String,
    pub new_url: String,
}

pub fn render_sitecheck_tab(
    ui: &mut Ui,
    pal: &Palette,
    state: &mut SiteCheckViewState,
    status: &WingStatus,
    targets: &[SiteTestTarget],
    results: &HashMap<String, SiteTestResult>,
    testing: bool,
    cmds: &mut Vec<UiCommand>,
) {
    horizontal_space_between(
        ui,
        |ui| {
            let active_txt = if status.active_node_name.is_empty() {
                "当前节点 · 未选择".to_string()
            } else {
                format!("当前节点 · {}", status.active_node_name)
            };
            badge(ui, &active_txt, pal.accent_soft, pal.accent);
        },
        |ui| {
            let btn_lbl = if testing { "检测中..." } else { "全部检测" };
            if glass_button(ui, pal, btn_lbl, true, !testing).clicked() {
                cmds.push(UiCommand::RunSiteTestAll);
            }
            if glass_button(ui, pal, if state.show_add { "收起" } else { "添加网站" }, false, true).clicked() {
                state.show_add = !state.show_add;
            }
        },
    );

    if state.show_add {
        ui.add_space(8.0);
        spotlight_card(ui, pal, false, 12, Vec2::new(12.0, 10.0), |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(TextEdit::singleline(&mut state.new_name).desired_width(130.0).hint_text("名称"));
                ui.add(TextEdit::singleline(&mut state.new_category).desired_width(100.0).hint_text("分类"));
                ui.add(
                    TextEdit::singleline(&mut state.new_url)
                        .desired_width(280.0)
                        .hint_text("https://example.com"),
                );
                if glass_button(ui, pal, "添加", true, true).clicked() {
                    let name = state.new_name.trim().to_string();
                    let url = state.new_url.trim().to_string();
                    if name.is_empty() || url.is_empty() {
                        cmds.push(UiCommand::Toast(ToastLevel::Warning, "请输入名称和网址".to_string()));
                    } else {
                        cmds.push(UiCommand::AddSiteTarget {
                            name,
                            category: state.new_category.trim().to_string(),
                            url,
                        });
                        state.new_name.clear();
                        state.new_category.clear();
                        state.new_url.clear();
                        state.show_add = false;
                    }
                }
            });
        });
    }

    ui.add_space(10.0);

    if targets.is_empty() {
        ui.vertical_centered(|ui| {
            ui.add_space(40.0);
            ui.label(RichText::new("暂无检测目标").color(pal.text_muted));
        });
        return;
    }

    let avail_w = ui.available_width();
    let cols = ((avail_w + 10.0) / 270.0).floor().clamp(1.0, 4.0) as usize;
    let gap = 10.0;
    let card_w = ((avail_w - gap * (cols as f32 - 1.0)) / cols as f32).max(200.0);

    ScrollArea::vertical()
        .id_salt("sitecheck_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for row in targets.chunks(cols) {
                ui.horizontal(|ui| {
                    for (ci, target) in row.iter().enumerate() {
                        if ci > 0 {
                            ui.add_space(gap);
                        }
                        let res = results.get(&target.id);
                        spotlight_card(ui, pal, false, 13, Vec2::new(12.0, 10.0), |ui| {
                            ui.set_width(card_w - 24.0);
                            ui.set_min_height(84.0);

                            horizontal_space_between(
                                ui,
                                |ui| {
                                    let dot_col = match res {
                                        Some(r) if r.ok => pal.ok,
                                        Some(_) => pal.err,
                                        None => pal.text_muted,
                                    };
                                    let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                                    ui.painter().circle_filled(r.center(), 4.0, dot_col);
                                    ui.label(RichText::new(&target.name).strong().size(13.5));
                                },
                                |ui| {
                                    badge(ui, &target.category, pal.glass_fill, pal.text_muted);
                                },
                            );

                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&target.url)
                                        .font(FontId::monospace(11.0))
                                        .color(pal.text_muted),
                                )
                                .truncate(),
                            );

                            ui.add_space(6.0);
                            horizontal_space_between(
                                ui,
                                |ui| {
                                    if let Some(r) = res {
                                        let status_str = if r.ok {
                                            format!("{} · {} ms", r.status_code, r.latency_ms)
                                        } else if !r.message.is_empty() {
                                            r.message.clone()
                                        } else {
                                            "不可达".to_string()
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(status_str)
                                                    .font(FontId::monospace(11.5))
                                                    .color(if r.ok { pal.ok } else { pal.err }),
                                            )
                                            .truncate(),
                                        );
                                    } else {
                                        ui.label(RichText::new("未检测").size(11.5).color(pal.text_muted));
                                    }
                                },
                                |ui| {
                                    if !target.preset {
                                        if mini_chip_button(ui, pal, "删除", Some(pal.err)).clicked() {
                                            cmds.push(UiCommand::AskConfirm {
                                                title: "删除检测网站".to_string(),
                                                message: format!("删除「{}」后无法恢复。", target.name),
                                                confirm_label: "删除".to_string(),
                                                action: ConfirmAction::DeleteSiteTarget {
                                                    id: target.id.clone(),
                                                },
                                            });
                                        }
                                    }
                                    if mini_chip_button(ui, pal, "检测", Some(pal.accent)).clicked() && !testing {
                                        cmds.push(UiCommand::RunSiteTestSingle(target.id.clone()));
                                    }
                                },
                            );
                        });
                    }
                });
                ui.add_space(gap);
            }
        });
}
