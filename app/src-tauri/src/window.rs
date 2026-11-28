//! Main window and tray icon.
//!
//! The window is created on demand and destroyed when closed (with "close to
//! tray" enabled), so the WebView does not use any memory while LTS sits in the tray.

#[cfg(desktop)]
use crate::{AppState, ScanKind};
#[cfg(desktop)]
use lts_core::tr;
#[cfg(desktop)]
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
#[cfg(desktop)]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
#[cfg(desktop)]
use tauri::Wry;
use tauri::{AppHandle, Manager, WebviewWindowBuilder};

const MAIN: &str = "main";
#[cfg(desktop)]
const TRAY: &str = "lts-tray";

/// Show the main window – focus it if it exists, otherwise create it.
pub fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(MAIN) {
        #[cfg(desktop)]
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let Some(cfg) = app.config().app.windows.iter().find(|w| w.label == MAIN).cloned() else { return };
    match WebviewWindowBuilder::from_config(app, &cfg).and_then(|b| b.build()) {
        Ok(w) => {
            let _ = w.set_focus();
        }
        Err(e) => eprintln!("could not open the main window: {e}"),
    }
}

/// Is the main window currently on screen?
#[cfg_attr(target_os = "android", allow(dead_code))]
pub fn is_visible(app: &AppHandle) -> bool {
    app.get_webview_window(MAIN).and_then(|w| w.is_visible().ok()).unwrap_or(false)
}

#[cfg(desktop)]
fn menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let state = app.state::<AppState>();
    let l = state.lang();
    let scanning = state.is_scanning();
    let open = MenuItem::with_id(app, "open", tr!(l, "Open LTS", "LTS öffnen"), true, None::<&str>)?;
    let quick = MenuItem::with_id(app, "quick", tr!(l, "Quick scan", "Schnellscan"), !scanning, None::<&str>)?;
    let stop = MenuItem::with_id(app, "stop", tr!(l, "Stop scan", "Scan abbrechen"), scanning, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", tr!(l, "Quit LTS", "LTS beenden"), true, None::<&str>)?;
    Menu::with_items(app, &[&open, &quick, &stop, &sep, &quit])
}

#[cfg(desktop)]
fn tooltip(app: &AppHandle) -> String {
    let state = app.state::<AppState>();
    let l = state.lang();
    if state.is_scanning() {
        tr!(l, "LTS – scanning …", "LTS – Scan läuft …").into()
    } else {
        "LTS – Lightweight Threat Scanner".into()
    }
}

#[cfg(desktop)]
pub fn create_tray(app: &AppHandle) -> tauri::Result<()> {
    let mut builder = TrayIconBuilder::with_id(TRAY)
        .tooltip(tooltip(app))
        .menu(&menu(app)?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show(app),
            "quick" => {
                if crate::launch_scan(app, ScanKind::Quick, Vec::new(), None, false).is_ok() {
                    show(app);
                }
            }
            "stop" => {
                if let Ok(g) = app.state::<AppState>().scan.lock() {
                    if let Some(s) = g.as_ref() {
                        s.control.resume();
                        s.control.cancel();
                    }
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

/// Update menu (language, scan state) and tooltip.
pub fn refresh_tray(app: &AppHandle) {
    #[cfg(mobile)]
    let _ = app;
    #[cfg(desktop)]
    if let Some(tray) = app.tray_by_id(TRAY) {
        if let Ok(m) = menu(app) {
            let _ = tray.set_menu(Some(m));
        }
        let _ = tray.set_tooltip(Some(tooltip(app)));
    }
}
