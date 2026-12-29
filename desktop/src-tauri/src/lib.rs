mod core;
mod tray;

use crate::core::{relaunch_current_app, CoreConnection, CoreManager};
use crate::tray::{setup_tray, show_main_window, update_tray, TrayHandles};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Manager, RunEvent, State, WindowEvent};

struct AppState {
    core: Arc<CoreManager>,
}

#[tauri::command]
fn get_core_connection(state: State<'_, AppState>) -> CoreConnection {
    state.core.connection()
}

#[tauri::command]
fn sync_tray_state(
    app: AppHandle,
    handles: State<'_, TrayHandles<tauri::Wry>>,
    proxy: bool,
    tun: bool,
    node_name: String,
    node_type: String,
    theme_mode: String,
) {
    update_tray(&app, &handles, proxy, tun, &node_name, &node_type, &theme_mode);
}

#[tauri::command]
fn restart_app(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let core = state.core.clone();
    std::thread::spawn(move || {
        core.graceful_shutdown();
        if relaunch_current_app(false).is_ok() {
            app.exit(0);
        }
    });
    Ok(())
}

#[tauri::command]
fn restart_as_admin(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let core = state.core.clone();
    relaunch_current_app(true)?;
    std::thread::spawn(move || {
        core.graceful_shutdown();
        app.exit(0);
    });
    Ok(())
}

#[tauri::command]
fn quit_app(app: AppHandle, state: State<'_, AppState>) {
    let core = state.core.clone();
    std::thread::spawn(move || {
        core.graceful_shutdown();
        app.exit(0);
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let core = Arc::new(CoreManager::new("127.0.0.1:10809"));
    let core_for_setup = core.clone();
    let core_for_exit = core.clone();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .manage(AppState { core })
        .invoke_handler(tauri::generate_handler![
            get_core_connection,
            sync_tray_state,
            restart_app,
            restart_as_admin,
            quit_app,
        ])
        .setup(move |app| {
            if let Err(err) = core_for_setup.start() {
                eprintln!("wing-core start warning: {err}");
            } else {
                let _ = core_for_setup.wait_ready(Duration::from_secs(4));
            }

            let handles = setup_tray(app.handle(), core_for_setup.clone())?;
            app.manage(handles);

            if let Some(window) = app.get_webview_window("main") {
                let win_clone = window.clone();
                window.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        // Hide to system tray for instant 0ms reopen.
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build wing desktop application");

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            core_for_exit.graceful_shutdown();
        }
    });
}
