use crate::models::{SystemConfig, WingStatus};
use crate::ui::theme::{badge, spotlight_card, Palette};
use egui::{FontId, RichText, ScrollArea, Ui, Vec2};

pub fn render_help_tab(
    ui: &mut Ui,
    pal: &Palette,
    status: &WingStatus,
    config: &SystemConfig,
    core_addr: &str,
) {
    let port = if config.proxy_port.is_empty() {
        "10808"
    } else {
        config.proxy_port.as_str()
    };

    ScrollArea::vertical()
        .id_salt("help_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let cards: &[(&str, Vec<(&str, String)>)] = &[
                (
                    "本地入口",
                    vec![
                        ("HTTP / SOCKS5", format!("127.0.0.1:{port}")),
                        ("控制核心", core_addr.to_string()),
                    ],
                ),
                (
                    "模式映射",
                    vec![
                        ("直连", "Proxy 关 · TUN 关".to_string()),
                        ("代理", "Proxy 开 · TUN 关".to_string()),
                        ("TUN", "Proxy 关 · TUN 开".to_string()),
                        ("代理+TUN", "Proxy 开 · TUN 开".to_string()),
                    ],
                ),
                (
                    "命令行规则",
                    vec![
                        ("匹配类型", "prefix / exact".to_string()),
                        ("动作", "direct / proxy / reject".to_string()),
                    ],
                ),
                (
                    "运行时",
                    vec![
                        (
                            "版本",
                            if status.version.is_empty() {
                                "1.0.8".to_string()
                            } else {
                                status.version.clone()
                            },
                        ),
                        (
                            "权限",
                            if status.is_admin {
                                "管理员".to_string()
                            } else {
                                "标准".to_string()
                            },
                        ),
                        ("预热池", format!("{}", status.warm_pool_size)),
                    ],
                ),
            ];

            for (title, rows) in cards {
                spotlight_card(ui, pal, false, 14, Vec2::new(16.0, 12.0), |ui| {
                    ui.set_width(ui.available_width());
                    egui::CollapsingHeader::new(RichText::new(*title).strong().size(13.5))
                        .default_open(true)
                        .show(ui, |ui| {
                            ui.add_space(4.0);
                            egui::Grid::new(("help_grid", *title))
                                .num_columns(2)
                                .spacing([18.0, 6.0])
                                .show(ui, |ui| {
                                    for (k, v) in rows {
                                        badge(ui, k, pal.glass_fill, pal.text_muted);
                                        ui.label(
                                            RichText::new(v)
                                                .font(FontId::monospace(12.0))
                                                .color(pal.text),
                                        );
                                        ui.end_row();
                                    }
                                });
                        });
                });
                ui.add_space(8.0);
            }
        });
}
