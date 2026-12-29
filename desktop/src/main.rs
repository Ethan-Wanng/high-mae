#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core;
mod models;
mod tray;
mod ui;

use crate::core::CoreManager;
use crate::tray::{load_egui_icon, ICON_APP_BYTES};
use crate::ui::app::WingApp;
use std::sync::Arc;
use std::time::Duration;

fn main() {
    #[cfg(windows)]
    let _single_instance = match crate::core::SingleInstanceGuard::acquire() {
        Some(guard) => guard,
        None => return,
    };

    let core = Arc::new(CoreManager::new("127.0.0.1:18080"));
    if let Err(err) = core.start() {
        show_fatal_error("wing 启动失败", &err);
        return;
    }
    if !core.wait_ready(Duration::from_secs(12)) {
        core.graceful_shutdown();
        show_fatal_error("wing 启动超时", "wing-core 未在规定时间内就绪，请检查端口 18080 是否被占用。");
        return;
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("wing")
        .with_inner_size([1200.0, 780.0])
        .with_min_inner_size([920.0, 600.0]);

    if let Some(icon) = load_egui_icon(ICON_APP_BYTES) {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let core_for_app = Arc::clone(&core);
    let _ = eframe::run_native(
        "wing",
        native_options,
        Box::new(move |cc| Ok(Box::new(WingApp::new(cc, core_for_app)))),
    );

    core.graceful_shutdown();
}

#[cfg(windows)]
fn show_fatal_error(title: &str, message: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };
    let t = to_wide(title);
    let m = to_wide(message);
    unsafe {
        MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn show_fatal_error(title: &str, message: &str) {
    eprintln!("{title}: {message}");
}
