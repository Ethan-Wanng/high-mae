use crate::models::*;
use crate::ui::theme::{
    badge, glass_button, glass_switch, horizontal_space_between, spotlight_card, Palette,
    TickerBank,
};
use crate::ui::UiCommand;
use egui::{FontId, RichText, ScrollArea, Ui, Vec2};

pub fn render_dashboard_tab(
    ui: &mut Ui,
    pal: &Palette,
    stats: &StatsPayload,
    node_traffic: &[NodeTrafficStats],
    privacy_mode: bool,
    tickers: &mut TickerBank,
    cmds: &mut Vec<UiCommand>,
) {
    let mem_alloc = tickers.smooth(ui.ctx(), "dash_mem", stats.mem_alloc as f64) as u64;
    let conns = tickers.smooth(ui.ctx(), "dash_conns", stats.connections as f64).round() as i32;
    let total_bytes = tickers.smooth(
        ui.ctx(),
        "dash_total",
        (stats.total_in + stats.total_out) as f64,
    ) as u64;
    let speed_in = tickers.smooth(ui.ctx(), "dash_sin", stats.speed_in as f64) as u64;
    let speed_out = tickers.smooth(ui.ctx(), "dash_sout", stats.speed_out as f64) as u64;

    ScrollArea::vertical()
        .id_salt("dashboard_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // 4 KPI Spotlight cards
            let avail_w = ui.available_width();
            let cols = if avail_w >= 860.0 { 4 } else { 2 };
            let gap = 10.0;
            let card_w = (avail_w - gap * (cols as f32 - 1.0)) / cols as f32;

            let kpis = [
                ("进程内存", format_bytes(mem_alloc), format!("Sys {}", format_bytes(stats.mem_sys))),
                ("活动连接", format!("{conns}"), format!("Goroutines {}", stats.goroutines)),
                (
                    "本次流量",
                    format_bytes(total_bytes),
                    format!("↓ {}  ↑ {}", format_bytes(stats.total_in), format_bytes(stats.total_out)),
                ),
                (
                    "当前速率",
                    format_speed(speed_in),
                    format!("↑ {}", format_speed(speed_out)),
                ),
            ];

            for row in kpis.chunks(cols) {
                ui.horizontal(|ui| {
                    for (idx, (title, value, sub)) in row.iter().enumerate() {
                        if idx > 0 {
                            ui.add_space(gap);
                        }
                        spotlight_card(ui, pal, false, 14, Vec2::new(14.0, 12.0), |ui| {
                            ui.set_width(card_w - 28.0);
                            ui.label(RichText::new(*title).size(12.0).color(pal.text_muted));
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(value)
                                    .font(FontId::monospace(20.0))
                                    .strong()
                                    .color(pal.text),
                            );
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(sub)
                                    .font(FontId::monospace(11.0))
                                    .color(pal.text_muted),
                            );
                        });
                    }
                });
                ui.add_space(gap);
            }

            // Node traffic pills
            if !node_traffic.is_empty() {
                spotlight_card(ui, pal, false, 14, Vec2::new(14.0, 11.0), |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("节点流量").strong().size(13.5));
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        for item in node_traffic.iter().take(10) {
                            badge(
                                ui,
                                &format!("{}  {}", item.node, format_bytes(item.total)),
                                pal.glass_fill,
                                pal.text,
                            );
                        }
                    });
                });
                ui.add_space(10.0);
            }

            // Traffic sessions
            spotlight_card(ui, pal, false, 14, Vec2::new(14.0, 12.0), |ui| {
                ui.set_width(ui.available_width());
                horizontal_space_between(
                    ui,
                    |ui| {
                        ui.label(RichText::new("会话流量").strong().size(13.5));
                    },
                    |ui| {
                        if glass_button(ui, pal, "刷新", false, true).clicked() {
                            cmds.push(UiCommand::RefreshStats);
                        }
                    },
                );
                ui.add_space(6.0);

                let mut sessions: Vec<&TrafficSession> = Vec::new();
                if let Some(ts) = &stats.traffic_sessions {
                    if let Some(cur) = &ts.current {
                        sessions.push(cur);
                    }
                    for s in ts.history.iter().take(12) {
                        sessions.push(s);
                    }
                }

                if sessions.is_empty() {
                    ui.label(RichText::new("暂无会话").color(pal.text_muted));
                } else {
                    egui::Grid::new("sessions_grid")
                        .num_columns(6)
                        .spacing([14.0, 6.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for h in ["模式", "开始", "时长", "代理", "直连", "总计"] {
                                ui.label(RichText::new(h).size(11.5).color(pal.text_muted));
                            }
                            ui.end_row();
                            for s in sessions {
                                badge(
                                    ui,
                                    &s.mode,
                                    if s.status == "Active" { pal.accent_soft } else { pal.glass_fill },
                                    if s.status == "Active" { pal.accent } else { pal.text_muted },
                                );
                                let start_short = s.start_time.get(..19).unwrap_or(&s.start_time).replace('T', " ");
                                ui.label(RichText::new(start_short).font(FontId::monospace(11.5)));
                                ui.label(RichText::new(&s.duration).font(FontId::monospace(11.5)));
                                ui.label(RichText::new(format_bytes(s.proxy_total)).font(FontId::monospace(11.5)));
                                ui.label(RichText::new(format_bytes(s.direct_total)).font(FontId::monospace(11.5)));
                                ui.label(
                                    RichText::new(format_bytes(s.total))
                                        .font(FontId::monospace(11.5))
                                        .strong(),
                                );
                                ui.end_row();
                            }
                        });
                }
            });

            ui.add_space(10.0);

            // Live connection logs
            spotlight_card(ui, pal, false, 14, Vec2::new(14.0, 12.0), |ui| {
                ui.set_width(ui.available_width());
                horizontal_space_between(
                    ui,
                    |ui| {
                        ui.label(RichText::new("实时连接").strong().size(13.5));
                    },
                    |ui| {
                        if glass_button(ui, pal, "清空", false, true).clicked() {
                            cmds.push(UiCommand::ClearLogs);
                        }
                        if glass_switch(ui, "privacy_sw", pal, privacy_mode, true).clicked() {
                            cmds.push(UiCommand::TogglePrivacy);
                        }
                        ui.label(RichText::new("隐私模式").size(12.0).color(pal.text_muted));
                    },
                );
                ui.add_space(6.0);

                let logs = stats.logs.as_deref().unwrap_or(&[]);
                if privacy_mode {
                    ui.label(RichText::new("隐私模式已开启").color(pal.text_muted));
                } else if logs.is_empty() {
                    ui.label(RichText::new("暂无连接").color(pal.text_muted));
                } else {
                    egui::Grid::new("conn_logs_grid")
                        .num_columns(5)
                        .spacing([14.0, 5.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for h in ["目标", "出口", "下行", "上行", "状态"] {
                                ui.label(RichText::new(h).size(11.5).color(pal.text_muted));
                            }
                            ui.end_row();
                            for entry in logs.iter().take(60) {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&entry.target).font(FontId::monospace(11.5)),
                                    )
                                    .truncate(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&entry.node).size(11.5).color(pal.text_muted),
                                    )
                                    .truncate(),
                                );
                                ui.label(RichText::new(format_bytes(entry.inbound)).font(FontId::monospace(11.5)));
                                ui.label(RichText::new(format_bytes(entry.outbound)).font(FontId::monospace(11.5)));
                                let active = entry.status.eq_ignore_ascii_case("active");
                                badge(
                                    ui,
                                    if active { "活动" } else { "关闭" },
                                    if active { pal.accent_soft } else { pal.glass_fill },
                                    if active { pal.ok } else { pal.text_muted },
                                );
                                ui.end_row();
                            }
                        });
                }
            });
        });
}
