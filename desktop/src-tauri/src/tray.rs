use crate::core::CoreManager;
use std::sync::Arc;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

const ICON_DIRECT_DARK: &[u8] = include_bytes!("../icons/tray-direct-dark.png");
const ICON_DIRECT_LIGHT: &[u8] = include_bytes!("../icons/tray-direct-light.png");
const ICON_PROXY: &[u8] = include_bytes!("../icons/tray-proxy.png");
const ICON_TUN: &[u8] = include_bytes!("../icons/tray-tun.png");
const ICON_PROXY_TUN: &[u8] = include_bytes!("../icons/tray-proxy-tun.png");

pub const TRAY_ID: &str = "wing-tray";

pub struct TrayHandles<R: Runtime> {
    pub node_item: MenuItem<R>,
}

pub fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn setup_tray<R: Runtime>(
    app: &AppHandle<R>,
    core: Arc<CoreManager>,
) -> tauri::Result<TrayHandles<R>> {
    let node_item = MenuItem::with_id(app, "node_info", "当前 · 未选择", false, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let show_item = MenuItem::with_id(app, "show", "打开 wing", true, None::<&str>)?;
    let preset_direct = MenuItem::with_id(app, "preset_direct", "直连", true, None::<&str>)?;
    let preset_proxy = MenuItem::with_id(app, "preset_proxy", "代理", true, None::<&str>)?;
    let preset_tun = MenuItem::with_id(app, "preset_tun", "TUN", true, None::<&str>)?;
    let preset_both = MenuItem::with_id(app, "preset_proxy_tun", "代理 + TUN", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let restart_item = MenuItem::with_id(app, "restart", "重启 wing", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "安全退出", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &node_item,
            &sep1,
            &show_item,
            &preset_direct,
            &preset_proxy,
            &preset_tun,
            &preset_both,
            &sep2,
            &restart_item,
            &quit_item,
        ],
    )?;

    let initial_icon = Image::from_bytes(ICON_DIRECT_DARK)?;
    let core_for_menu = core.clone();

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(initial_icon)
        .tooltip("wing 1.0.8")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "show" => show_main_window(app),
            "preset_direct" => {
                let c = core_for_menu.clone();
                std::thread::spawn(move || c.set_preset("direct"));
            }
            "preset_proxy" => {
                let c = core_for_menu.clone();
                std::thread::spawn(move || c.set_preset("proxy"));
            }
            "preset_tun" => {
                let c = core_for_menu.clone();
                std::thread::spawn(move || c.set_preset("tun"));
            }
            "preset_proxy_tun" => {
                let c = core_for_menu.clone();
                std::thread::spawn(move || c.set_preset("proxy_tun"));
            }
            "restart" => {
                let c = core_for_menu.clone();
                let handle = app.clone();
                std::thread::spawn(move || {
                    c.graceful_shutdown();
                    if crate::core::relaunch_current_app(false).is_ok() {
                        handle.exit(0);
                    }
                });
            }
            "quit" => {
                let c = core_for_menu.clone();
                let handle = app.clone();
                std::thread::spawn(move || {
                    c.graceful_shutdown();
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .build(app)?;

    Ok(TrayHandles { node_item })
}

pub fn update_tray<R: Runtime>(
    app: &AppHandle<R>,
    handles: &TrayHandles<R>,
    proxy: bool,
    tun: bool,
    node_name: &str,
    node_type: &str,
    theme_mode: &str,
) {
    let icon_bytes = match (proxy, tun) {
        (true, true) => ICON_PROXY_TUN,
        (true, false) => ICON_PROXY,
        (false, true) => ICON_TUN,
        (false, false) => {
            if theme_mode == "light" {
                ICON_DIRECT_LIGHT
            } else {
                ICON_DIRECT_DARK
            }
        }
    };

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(img) = Image::from_bytes(icon_bytes) {
            let _ = tray.set_icon(Some(img));
        }
        let mode_label = match (proxy, tun) {
            (true, true) => "代理 + TUN",
            (true, false) => "代理",
            (false, true) => "TUN",
            (false, false) => "直连",
        };
        let tip = if node_name.is_empty() {
            format!("wing 1.0.8 · {mode_label}")
        } else {
            format!("wing 1.0.8 · {mode_label} · {node_name}")
        };
        let _ = tray.set_tooltip(Some(tip));
    }

    let label = if node_name.is_empty() {
        "当前 · 直连".to_string()
    } else if node_type.is_empty() {
        format!("当前 · {node_name}")
    } else {
        format!("当前 · [{}] {node_name}", node_type.to_uppercase())
    };
    let _ = handles.node_item.set_text(label);
}
