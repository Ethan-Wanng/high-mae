use crate::core::ToastLevel;
use crate::models::*;
use crate::ui::theme::{
    badge, glass_button, glass_segmented_tabs, glass_switch, horizontal_space_between,
    spotlight_card, Palette,
};
use crate::ui::{SettingsSubTab, UiCommand};
use egui::{RichText, ScrollArea, TextEdit, Ui, Vec2};

pub struct SettingsViewState {
    pub sub_tab: SettingsSubTab,
    pub port_draft: String,
    pub port_dirty: bool,
}

impl Default for SettingsViewState {
    fn default() -> Self {
        Self {
            sub_tab: SettingsSubTab::Runtime,
            port_draft: "10808".to_string(),
            port_dirty: false,
        }
    }
}

pub fn render_settings_tab(
    ui: &mut Ui,
    pal: &Palette,
    state: &mut SettingsViewState,
    status: &WingStatus,
    config: &SystemConfig,
    cmds: &mut Vec<UiCommand>,
) {
    if !state.port_dirty && state.port_draft != config.proxy_port && !config.proxy_port.is_empty() {
        state.port_draft = config.proxy_port.clone();
    }

    if let Some(next) = glass_segmented_tabs(
        ui,
        "settings_sub_tabs",
        pal,
        state.sub_tab,
        &[
            (SettingsSubTab::Runtime, "运行"),
            (SettingsSubTab::Preferences, "偏好"),
            (SettingsSubTab::RoutingDns, "路由与 DNS"),
        ],
        32.0,
    ) {
        state.sub_tab = next;
    }

    ui.add_space(10.0);

    ScrollArea::vertical()
        .id_salt("settings_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| match state.sub_tab {
            SettingsSubTab::Runtime => {
                spotlight_card(ui, pal, false, 14, Vec2::new(16.0, 14.0), |ui| {
                    ui.set_width(ui.available_width());

                    setting_switch_row(
                        ui,
                        pal,
                        "sys_proxy_sw",
                        "系统代理",
                        None,
                        status.proxy,
                        !status.proxy_pending,
                        || {
                            cmds.push(UiCommand::ToggleAction {
                                kind: "proxy",
                                enable: !status.proxy,
                            });
                        },
                    );
                    ui.separator();

                    let is_global = status.mode.eq_ignore_ascii_case("global");
                    setting_switch_row(
                        ui,
                        pal,
                        "global_mode_sw",
                        "全局路由",
                        Some(if is_global { "Global" } else { "Rule" }),
                        is_global,
                        true,
                        || {
                            cmds.push(UiCommand::ToggleAction {
                                kind: "mode",
                                enable: !is_global,
                            });
                        },
                    );
                    ui.separator();

                    let admin_tag = if !status.is_admin { Some("需管理员") } else { None };
                    setting_switch_row(
                        ui,
                        pal,
                        "tun_sw",
                        "隧道连接",
                        admin_tag,
                        status.tun,
                        !status.tun_pending,
                        || {
                            cmds.push(UiCommand::ToggleAction {
                                kind: "tun",
                                enable: !status.tun,
                            });
                        },
                    );
                    ui.separator();

                    setting_switch_row(
                        ui,
                        pal,
                        "webrtc_sw",
                        "WebRTC 防泄露",
                        None,
                        status.webrtc,
                        true,
                        || {
                            cmds.push(UiCommand::ToggleAction {
                                kind: "webrtc",
                                enable: !status.webrtc,
                            });
                        },
                    );
                });

                ui.add_space(10.0);

                spotlight_card(ui, pal, false, 14, Vec2::new(16.0, 14.0), |ui| {
                    ui.set_width(ui.available_width());
                    horizontal_space_between(
                        ui,
                        |ui| {
                            ui.label(RichText::new("本地 HTTP 端口").size(13.5));
                        },
                        |ui| {
                            if glass_button(ui, pal, "保存", true, true).clicked() {
                                let port_str = state.port_draft.trim();
                                match port_str.parse::<u16>() {
                                    Ok(p) if p > 0 => {
                                        let mut next = config.clone();
                                        next.proxy_port = p.to_string();
                                        state.port_dirty = false;
                                        cmds.push(UiCommand::SaveSystemConfig(next));
                                    }
                                    _ => {
                                        cmds.push(UiCommand::Toast(
                                            ToastLevel::Warning,
                                            "端口需在 1–65535 之间".to_string(),
                                        ));
                                    }
                                }
                            }
                            let resp = ui.add(
                                TextEdit::singleline(&mut state.port_draft)
                                    .desired_width(92.0)
                                    .hint_text("10808"),
                            );
                            if resp.changed() {
                                state.port_dirty = true;
                            }
                        },
                    );

                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(6.0);

                    horizontal_space_between(
                        ui,
                        |ui| {
                            ui.label(RichText::new("进程控制").size(13.5));
                        },
                        |ui| {
                            if glass_button(ui, pal, "管理员重启", false, true).clicked() {
                                cmds.push(UiCommand::RestartApp { as_admin: true });
                            }
                            if glass_button(ui, pal, "重启", false, true).clicked() {
                                cmds.push(UiCommand::RestartApp { as_admin: false });
                            }
                        },
                    );
                });
            }

            SettingsSubTab::Preferences => {
                spotlight_card(ui, pal, false, 14, Vec2::new(16.0, 14.0), |ui| {
                    ui.set_width(ui.available_width());

                    setting_switch_row(
                        ui,
                        pal,
                        "bing_sw",
                        "防 Bing CN 跳转",
                        None,
                        config.prevent_bing_cn_redirect,
                        true,
                        || {
                            let mut next = config.clone();
                            next.prevent_bing_cn_redirect = !next.prevent_bing_cn_redirect;
                            cmds.push(UiCommand::SaveSystemConfig(next));
                        },
                    );
                    ui.separator();

                    setting_switch_row(
                        ui,
                        pal,
                        "ipv6_sw",
                        "IPv6 优先",
                        None,
                        config.prefer_ipv6,
                        true,
                        || {
                            let mut next = config.clone();
                            next.prefer_ipv6 = !next.prefer_ipv6;
                            cmds.push(UiCommand::SaveSystemConfig(next));
                        },
                    );
                    ui.separator();

                    setting_switch_row(
                        ui,
                        pal,
                        "auto_admin_sw",
                        "自动管理员重启",
                        None,
                        config.auto_restart_as_admin,
                        true,
                        || {
                            let mut next = config.clone();
                            next.auto_restart_as_admin = !next.auto_restart_as_admin;
                            cmds.push(UiCommand::SaveSystemConfig(next));
                        },
                    );
                    ui.separator();

                    setting_switch_row(
                        ui,
                        pal,
                        "startup_sw",
                        "开机自启动",
                        None,
                        config.startup_enabled,
                        true,
                        || {
                            let mut next = config.clone();
                            next.startup_enabled = !next.startup_enabled;
                            cmds.push(UiCommand::SaveSystemConfig(next));
                        },
                    );
                    ui.separator();

                    ui.add_space(4.0);
                    horizontal_space_between(
                        ui,
                        |ui| {
                            ui.label(RichText::new("外观").size(13.5));
                        },
                        |ui| {
                            let theme_idx = match config.theme_mode.as_str() {
                                "dark" => 1,
                                "light" => 2,
                                _ => 0,
                            };
                            if let Some(next_idx) = glass_segmented_tabs(
                                ui,
                                "theme_mode_tabs",
                                pal,
                                theme_idx,
                                &[(0, "跟随系统"), (1, "深色"), (2, "浅色")],
                                28.0,
                            ) {
                                let mut next = config.clone();
                                next.theme_mode = match next_idx {
                                    1 => "dark".to_string(),
                                    2 => "light".to_string(),
                                    _ => "system".to_string(),
                                };
                                cmds.push(UiCommand::SaveSystemConfig(next));
                            }
                        },
                    );
                });
            }

            SettingsSubTab::RoutingDns => {
                spotlight_card(ui, pal, false, 14, Vec2::new(16.0, 14.0), |ui| {
                    ui.set_width(ui.available_width());

                    action_row(ui, pal, "分流与命令行规则", "编辑", true, || {
                        cmds.push(UiCommand::OpenRulesModal);
                    });
                    ui.separator();

                    action_row(ui, pal, "嗅探直连域名", "立即嗅探", false, || {
                        cmds.push(UiCommand::SniffDirectDomains);
                    });
                    ui.separator();

                    action_row(ui, pal, "DNS 规则", "编辑", true, || {
                        cmds.push(UiCommand::OpenDnsModal);
                    });
                });
            }
        });
}

fn setting_switch_row(
    ui: &mut Ui,
    pal: &Palette,
    id: &str,
    label: &str,
    tag: Option<&str>,
    value: bool,
    enabled: bool,
    on_toggle: impl FnOnce(),
) {
    ui.add_space(4.0);
    horizontal_space_between(
        ui,
        |ui| {
            ui.label(RichText::new(label).size(13.5));
            if let Some(t) = tag {
                badge(ui, t, pal.glass_fill, pal.warn);
            }
        },
        |ui| {
            if glass_switch(ui, id, pal, value, enabled).clicked() {
                on_toggle();
            }
        },
    );
    ui.add_space(4.0);
}

fn action_row(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    btn: &str,
    tinted: bool,
    on_click: impl FnOnce(),
) {
    ui.add_space(4.0);
    horizontal_space_between(
        ui,
        |ui| {
            ui.label(RichText::new(label).size(13.5));
        },
        |ui| {
            if glass_button(ui, pal, btn, tinted, true).clicked() {
                on_click();
            }
        },
    );
    ui.add_space(4.0);
}
