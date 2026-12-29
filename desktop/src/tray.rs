use crate::models::NetworkPreset;
use muda::{Menu, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

pub const ICON_APP_BYTES: &[u8] = include_bytes!("../icons/icon.png");
pub const ICON_DIRECT_DARK: &[u8] = include_bytes!("../icons/tray-direct-dark.png");
pub const ICON_DIRECT_LIGHT: &[u8] = include_bytes!("../icons/tray-direct-light.png");
pub const ICON_PROXY: &[u8] = include_bytes!("../icons/tray-proxy.png");
pub const ICON_TUN: &[u8] = include_bytes!("../icons/tray-tun.png");
pub const ICON_PROXY_TUN: &[u8] = include_bytes!("../icons/tray-proxy-tun.png");

pub enum TrayAction {
    ShowWindow,
    SetPreset(NetworkPreset),
    Restart,
    Quit,
}

pub struct NativeTray {
    tray: TrayIcon,
    node_item: MenuItem,
    last_icon_key: (NetworkPreset, bool),
    last_label: String,
}

impl NativeTray {
    pub fn new() -> Option<Self> {
        let node_item = MenuItem::with_id("node", "当前 · 未选择", false, None);
        let sep1 = PredefinedMenuItem::separator();
        let show_item = MenuItem::with_id("show", "打开 wing", true, None);
        let direct_item = MenuItem::with_id("preset_direct", "直连", true, None);
        let proxy_item = MenuItem::with_id("preset_proxy", "代理", true, None);
        let tun_item = MenuItem::with_id("preset_tun", "TUN", true, None);
        let both_item = MenuItem::with_id("preset_proxy_tun", "代理 + TUN", true, None);
        let sep2 = PredefinedMenuItem::separator();
        let restart_item = MenuItem::with_id("restart", "重启 wing", true, None);
        let quit_item = MenuItem::with_id("quit", "安全退出", true, None);

        let menu = Menu::new();
        let _ = menu.append_items(&[
            &node_item,
            &sep1,
            &show_item,
            &direct_item,
            &proxy_item,
            &tun_item,
            &both_item,
            &sep2,
            &restart_item,
            &quit_item,
        ]);

        let icon = load_icon(ICON_DIRECT_DARK)?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("wing 1.0.8")
            .with_icon(icon)
            .with_menu_on_left_click(false)
            .build()
            .ok()?;

        Some(Self {
            tray,
            node_item,
            last_icon_key: (NetworkPreset::Direct, false),
            last_label: String::new(),
        })
    }

    pub fn sync(&mut self, preset: NetworkPreset, is_light: bool, node_name: &str, node_type: &str) {
        let icon_key = (preset, is_light);
        if self.last_icon_key != icon_key {
            let bytes = match preset {
                NetworkPreset::ProxyTun => ICON_PROXY_TUN,
                NetworkPreset::Proxy => ICON_PROXY,
                NetworkPreset::Tun => ICON_TUN,
                NetworkPreset::Direct => {
                    if is_light {
                        ICON_DIRECT_LIGHT
                    } else {
                        ICON_DIRECT_DARK
                    }
                }
            };
            if let Some(icon) = load_icon(bytes) {
                let _ = self.tray.set_icon(Some(icon));
            }
            self.last_icon_key = icon_key;
        }

        let label = if node_name.is_empty() {
            "当前 · 直连".to_string()
        } else if node_type.is_empty() {
            format!("当前 · {node_name}")
        } else {
            format!("当前 · [{}] {node_name}", node_type.to_uppercase())
        };

        if self.last_label != label {
            self.node_item.set_text(&label);
            let tip = if node_name.is_empty() {
                format!("wing 1.0.8 · {}", preset.label())
            } else {
                format!("wing 1.0.8 · {} · {node_name}", preset.label())
            };
            let _ = self.tray.set_tooltip(Some(tip));
            self.last_label = label;
        }
    }
}

pub fn load_icon(bytes: &[u8]) -> Option<Icon> {
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Icon::from_rgba(img.into_raw(), w, h).ok()
}

pub fn load_egui_icon(bytes: &[u8]) -> Option<egui::IconData> {
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width: w,
        height: h,
    })
}
