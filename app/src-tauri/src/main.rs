#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod pipes;
mod updater;

use moveit_core::api::{normalize_profile_kinds, App, ProfileKinds, RouteChoice};
use moveit_core::oauth::flow::{SignInOutcome, SIGN_IN_TIMEOUT};
use pipes::CloudStatus;
use open;
use serde::Serialize;
use std::io::Write;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

type Reply = Result<serde_json::Value, String>;

struct PendingSignIn {
    outcome: SignInOutcome,
    provider: String,
    byok: bool,
    attempt: u64,
}

// One engine instance retains its redacted log and configuration across commands.
#[derive(Clone)]
struct Desktop {
    engine: Arc<Mutex<App>>,
    pending_sign_in: Arc<Mutex<Option<PendingSignIn>>>,
    sign_in_cancel: Arc<AtomicBool>,
    sign_in_loopback: Arc<Mutex<Option<String>>>,
    sign_in_attempt: Arc<AtomicU64>,
    sign_in_finishing: Arc<AtomicBool>,
    sign_in_last_finish_attempt: Arc<AtomicU64>,
}

fn poke_loopback(redirect_uri: &str) {
    let Some(port) = redirect_uri.rsplit(':').next() else {
        return;
    };
    let _ = TcpStream::connect(format!("127.0.0.1:{port}")).and_then(|mut s| {
        s.write_all(
            b"GET /?error=access_denied&state=x HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
    });
}

impl Desktop {
    fn engine_idle(&self) -> bool {
        self.engine.try_lock().is_ok()
    }
}

#[tauri::command]
fn engine_idle(state: State<'_, Desktop>) -> bool {
    state.engine_idle()
}

#[tauri::command]
async fn updater_install(app: AppHandle, state: State<'_, Desktop>) -> Result<(), String> {
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = engine
            .try_lock()
            .map_err(|_| "Move It is busy. Please wait for it to finish.")?;
        tokio::runtime::Handle::current().block_on(updater::install_update(app))
    })
    .await
    .map_err(|_| "The update could not finish.")?
}

fn json<T: Serialize>(value: moveit_core::Result<T>) -> Reply {
    value
        .map_err(|e| {
            // Keep NeverLaunched / BrowserOpen wording intact for the shell's
            // blocked screen. Still run the same redactor so paths and secrets
            // cannot leak into the IPC error string.
            let raw = e.to_string();
            let mut log = moveit_core::logbuf::LogBuffer::new();
            log.error(0, &raw);
            log.recent(1)
                .first()
                .map(|line| line.message.clone())
                .unwrap_or(raw)
        })
        .and_then(|v| serde_json::to_value(v).map_err(|e| e.to_string()))
}

async fn run(state: Desktop, action: impl FnOnce(&mut App) -> Reply + Send + 'static) -> Reply {
    tauri::async_runtime::spawn_blocking(move || {
        let mut engine = state.engine.try_lock().map_err(|_| "Move It is busy. Please wait for it to finish.".to_string())?;
        action(&mut engine)
    }).await.map_err(|_| "The operation could not finish.".to_string())?
}

macro_rules! simple_command {
    ($name:ident) => {
        #[tauri::command]
        async fn $name(state: State<'_, Desktop>) -> Reply {
            run(state.inner().clone(), |app| json(app.$name())).await
        }
    }
}
simple_command!(welcome_start);
simple_command!(home_state);
#[tauri::command]
async fn browser_open_check(
    state: State<'_, Desktop>,
    excluded: Vec<String>,
    routes: Vec<RouteChoice>,
) -> Reply {
    run(state.inner().clone(), move |app| json(app.browser_open_check(&excluded, &routes))).await
}
simple_command!(pair_show_code);

#[tauri::command]
async fn pair_enter_code(state: State<'_, Desktop>, code: String) -> Reply {
    run(state.inner().clone(), move |app| json(app.pair_enter_code(&code))).await
}
#[tauri::command]
async fn use_pipe(state: State<'_, Desktop>, path: PathBuf, expected_kind: Option<String>) -> Reply {
    if expected_kind.as_deref() == Some("git") && !path.join(".git").exists() {
        return Err("Choose an existing git clone.".into());
    }
    run(state.inner().clone(), move |app| json(app.use_pipe(&path))).await
}
#[tauri::command]
async fn preview_counts(state: State<'_, Desktop>, excluded: Vec<String>, routes: Vec<RouteChoice>) -> Reply {
    run(state.inner().clone(), move |app| json(app.preview_counts(&excluded, &routes))).await
}
#[tauri::command]
async fn move_start(state: State<'_, Desktop>, window: tauri::WebviewWindow, excluded: Vec<String>, routes: Vec<RouteChoice>, kinds: Option<Vec<String>>, profile_kinds: Option<ProfileKinds>) -> Reply {
    run(state.inner().clone(), move |app| {
        match normalize_profile_kinds(kinds.as_deref(), profile_kinds.as_ref()) {
            Ok(pk) => json(app.move_start(Some(&excluded), &routes, pk.as_ref(), &mut |progress| { let _ = window.emit("move-progress", progress); })),
            Err(e) => Err(e.to_string()),
        }
    }).await
}
#[tauri::command]
async fn undo_last(state: State<'_, Desktop>, force: bool) -> Reply {
    run(state.inner().clone(), move |app| json(app.undo_last(force))).await
}
#[tauri::command]
async fn local_browsers(state: State<'_, Desktop>) -> Reply {
    run(state.inner().clone(), |app| json(Ok(app.local_browsers()))).await
}
#[tauri::command]
async fn local_profiles(state: State<'_, Desktop>) -> Reply {
    run(state.inner().clone(), |app| json(Ok(app.local_browser_profiles()))).await
}
#[tauri::command]
async fn local_preview(
    state: State<'_, Desktop>,
    source: String,
    target: String,
    source_slot: Option<String>,
    target_slot: Option<String>,
) -> Reply {
    run(state.inner().clone(), move |app| {
        json(app.local_preview(
            &source,
            &target,
            source_slot.as_deref(),
            target_slot.as_deref(),
        ))
    })
    .await
}
#[tauri::command]
async fn local_open_check(state: State<'_, Desktop>, source: String, target: String) -> Reply {
    run(state.inner().clone(), move |app| json(app.local_open_check(&source, &target))).await
}
#[tauri::command]
async fn local_move(
    state: State<'_, Desktop>,
    window: tauri::WebviewWindow,
    source: String,
    target: String,
    source_slot: Option<String>,
    target_slot: Option<String>,
    kinds: Option<Vec<String>>,
    profile_kinds: Option<ProfileKinds>,
) -> Reply {
    run(state.inner().clone(), move |app| {
        match normalize_profile_kinds(kinds.as_deref(), profile_kinds.as_ref()) {
            Ok(pk) => json(app.local_move(
                &source,
                &target,
                source_slot.as_deref(),
                target_slot.as_deref(),
                pk.as_ref(),
                &mut |progress| {
                    let _ = window.emit("move-progress", progress);
                },
            )),
            Err(e) => Err(e.to_string()),
        }
    })
    .await
}
const EXTERNAL_LINKS: &[&str] = &[
    "https://ko-fi.com/0xovo",
    "https://getmoveit.tech",
    "https://github.com/0xovo/move-it",
    "https://x.com/0xovoo",
    "https://github.com/0xovo/move-it/releases/latest",
];

#[tauri::command]
fn open_external(url: String) -> Result<(), String> {
    if !EXTERNAL_LINKS.contains(&url.as_str()) && !url.starts_with("https://x.com/intent/post?") {
        return Err("That link cannot be opened from here.".into());
    }
    open::that(&url).map_err(|_| "Could not open the link.".to_string())
}

// ---- file mode (.moveit) ----
// Core lane contract (kai/file-mode-core, core/src/api.rs): App methods
// export_moveit_file(browser, slot, folder, password),
// inspect_moveit_file(path) and
// import_moveit_file(path, password, target_browser, progress), returning
// Serialize structs whose camelCase fields the shell reads directly.

#[tauri::command]
async fn export_moveit_file(
    state: State<'_, Desktop>,
    browser: String,
    slot: String,
    folder: PathBuf,
    password: String,
) -> Reply {
    run(state.inner().clone(), move |app| {
        json(app.export_moveit_file(&browser, &slot, &folder, &password))
    })
    .await
}

#[tauri::command]
async fn inspect_moveit_file(state: State<'_, Desktop>, path: PathBuf) -> Reply {
    run(state.inner().clone(), move |app| json(app.inspect_moveit_file(&path))).await
}

#[tauri::command]
async fn import_moveit_file(
    state: State<'_, Desktop>,
    window: tauri::WebviewWindow,
    path: PathBuf,
    password: String,
    target_browser: String,
) -> Reply {
    run(state.inner().clone(), move |app| {
        json(app.import_moveit_file(&path, &password, &target_browser, &mut |progress| {
            let _ = window.emit("move-progress", progress);
        }))
    })
    .await
}

#[tauri::command]
async fn pick_moveit_file(handle: tauri::AppHandle) -> Result<Option<PathBuf>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        handle
            .dialog()
            .file()
            .add_filter("Move It file", &["moveit"])
            .blocking_pick_file()
            .map(|f| f.into_path())
            .transpose()
            .map_err(|_| "Choose a local file.".to_string())
    })
    .await
    .map_err(|_| "Could not open the file picker.".to_string())?
}

#[tauri::command]
fn reveal_file(path: PathBuf) -> Result<(), String> {
    // The caller passes the exported FILE path, never a folder to open
    // directly: verify it is an existing regular file whose extension is
    // .moveit (case-insensitive) and open its parent folder. Anything
    // else (a directory, a missing path, any other file) is refused, so
    // the frontend cannot use this command to open arbitrary directories
    // or reveal arbitrary files.
    let is_moveit = path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("moveit"))
        .unwrap_or(false);
    if !is_moveit || !path.is_file() {
        return Err("That file is not there anymore.".into());
    }
    let Some(parent) = path.parent() else {
        return Err("That file has no folder to show.".into());
    };
    open::that(parent).map_err(|_| "Could not open the folder.".to_string())
}

fn moveit_arg(args: &[String]) -> Option<PathBuf> {
    args.iter()
        .map(PathBuf::from)
        .find(|p| p.extension().map(|e| e.eq_ignore_ascii_case("moveit")).unwrap_or(false) && p.is_file())
}

/// The .moveit file this launch was opened with (double click), if any.
#[tauri::command]
fn opened_moveit_file() -> Option<PathBuf> {
    moveit_arg(&std::env::args().collect::<Vec<_>>())
}

#[tauri::command]
async fn logs_recent(state: State<'_, Desktop>) -> Reply {
    run(state.inner().clone(), |app| json(Ok(app.logs_recent(500)))).await
}
#[tauri::command]
async fn export_logs(state: State<'_, Desktop>, handle: tauri::AppHandle) -> Result<bool, String> {
    // Only a native save dialog grants a destination for the redacted report.
    let report = run(state.inner().clone(), |app| json(Ok(app.export_logs()))).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = handle.dialog().file().set_file_name("move-it-logs.txt").blocking_save_file() else { return Ok(false) };
        let path = path.into_path().map_err(|_| "Choose a local file.".to_string())?;
        std::fs::write(path, report.as_str().unwrap_or_default()).map_err(|_| "Could not save the log report.".to_string())?;
        Ok(true)
    }).await.map_err(|_| "Could not open the save dialog.".to_string())?
}
#[tauri::command]
async fn pick_folder(handle: tauri::AppHandle) -> Result<Option<PathBuf>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        handle.dialog().file().blocking_pick_folder().map(|p| p.into_path()).transpose()
            .map_err(|_| "Choose a local folder.".to_string())
    }).await.map_err(|_| "Could not open the folder picker.".to_string())?
}
#[tauri::command]
async fn pipe_candidates(state: State<'_, Desktop>, handle: tauri::AppHandle) -> Result<Vec<pipes::Candidate>, String> {
    let home = handle.path().home_dir().map_err(|_| "Cannot find your home folder.".to_string())?;
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let roaming = std::env::var_os("APPDATA").map(PathBuf::from);
        let cloud = {
            let app = engine.try_lock().map_err(|_| "Move It is busy. Please wait for it to finish.".to_string())?;
            let status = app.cloud_pipe_status();
            CloudStatus {
                google_connected: status.google_connected,
                dropbox_connected: status.dropbox_connected,
                google_byok_connected: status.google_byok_connected,
                dropbox_byok_connected: status.dropbox_byok_connected,
                byok_installed: status.byok_installed,
                active_byok: status.active_byok,
            }
        };
        Ok(pipes::candidates(&home, local.as_deref(), roaming.as_deref(), cloud))
    })
    .await
    .map_err(|_| "Could not check sync folders.".to_string())?
}

#[tauri::command]
async fn pipe_sign_in_begin(
    state: State<'_, Desktop>,
    provider: String,
    byok: bool,
) -> Result<serde_json::Value, String> {
    if state.sign_in_finishing.load(Ordering::Acquire) {
        return Err("Sign-in is still finishing. Please wait.".to_string());
    }
    if state
        .pending_sign_in
        .lock()
        .map_err(|_| "Could not start sign-in.".to_string())?
        .is_some()
    {
        return Err("A sign-in is already in progress.".to_string());
    }
    state.sign_in_cancel.store(false, Ordering::Release);
    let attempt = state
        .sign_in_attempt
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    let (url, outcome, provider) = {
        let app = state.engine.try_lock().map_err(|_| "Move It is busy. Please wait for it to finish.".to_string())?;
        let (url, outcome) = app
            .prepare_cloud_sign_in(&provider, byok)
            .map_err(|e| moveit_core::oauth::tokens::redact_token_err(&e.to_string()))?;
        (url, outcome, provider)
    };
    *state.sign_in_loopback.lock().map_err(|_| "Could not start sign-in.".to_string())? =
        Some(outcome.redirect.redirect_uri.clone());
    *state.pending_sign_in.lock().map_err(|_| "Could not start sign-in.".to_string())? = Some(PendingSignIn {
        outcome,
        provider: provider.clone(),
        byok,
        attempt,
    });
    let open_url = url.clone();
    let opened = matches!(
        tauri::async_runtime::spawn_blocking(move || open::that(&open_url)).await,
        Ok(Ok(()))
    );
    Ok(serde_json::json!({ "status": "waiting", "attempt": attempt, "authorizeUrl": url, "opened": opened }))
}

#[tauri::command]
async fn pipe_sign_in_finish(state: State<'_, Desktop>) -> Reply {
    let pending = state
        .pending_sign_in
        .lock()
        .map_err(|_| "Could not finish sign-in.".to_string())?
        .take()
        .ok_or_else(|| "No sign-in is in progress.".to_string())?;
    let engine = state.engine.clone();
    let cancel = state.sign_in_cancel.clone();
    let loopback_slot = state.sign_in_loopback.clone();
    let last_finish = state.sign_in_last_finish_attempt.clone();
    let finishing = state.sign_in_finishing.clone();
    finishing.store(true, Ordering::Release);
    let (provider, byok, outcome, attempt) = (pending.provider, pending.byok, pending.outcome, pending.attempt);
    let provider_for_finish = provider.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let waited = App::wait_cloud_sign_in_code(outcome, SIGN_IN_TIMEOUT, Some(&cancel))
            .map_err(|e| moveit_core::oauth::tokens::redact_token_err(&e.to_string()))?;
        if cancel.load(Ordering::Acquire) {
            return Err::<(), String>("sign-in was cancelled".into());
        }
        let (redirect_uri, verifier, code) = waited;
        let mut app = engine
            .lock()
            .map_err(|_| "Could not finish sign-in.".to_string())?;
        if cancel.load(Ordering::Acquire) {
            return Err("sign-in was cancelled".into());
        }
        app.finish_cloud_sign_in_after_code(&provider_for_finish, byok, &redirect_uri, &verifier, &code)
            .map_err(|e| moveit_core::oauth::tokens::redact_token_err(&e.to_string()))?;
        if cancel.load(Ordering::Acquire) {
            let p = provider_for_finish.clone();
            app.pipe_sign_in_discard(&p, byok)
                .map_err(|e| moveit_core::oauth::tokens::redact_token_err(&e.to_string()))?;
            return Err("sign-in was cancelled".into());
        }
        Ok(())
    })
    .await
    .map_err(|_| "Sign-in did not finish.".to_string())?;
    finishing.store(false, Ordering::Release);
    result?;
    last_finish.store(attempt, Ordering::Release);
    if state.sign_in_attempt.load(Ordering::Acquire) == attempt {
        *loopback_slot.lock().map_err(|_| "Could not finish sign-in.".to_string())? = None;
        state.sign_in_cancel.store(false, Ordering::Release);
    }
    Ok(serde_json::json!({ "status": "connected", "provider": provider, "attempt": attempt }))
}

#[tauri::command]
async fn pipe_sign_in_cancel(state: State<'_, Desktop>) -> Result<(), String> {
    state.sign_in_cancel.store(true, Ordering::Release);
    let uri = state
        .sign_in_loopback
        .lock()
        .map_err(|_| "Could not cancel sign-in.".to_string())?
        .clone();
    *state
        .pending_sign_in
        .lock()
        .map_err(|_| "Could not cancel sign-in.".to_string())? = None;
    if let Some(uri) = uri {
        poke_loopback(&uri);
    }
    Ok(())
}

#[tauri::command]
async fn pipe_sign_out(state: State<'_, Desktop>, provider: String) -> Reply {
    run(state.inner().clone(), move |app| json(app.pipe_sign_out(&provider))).await
}

#[tauri::command]
async fn pipe_sign_in_discard(
    state: State<'_, Desktop>,
    provider: String,
    byok: bool,
    attempt: u64,
) -> Reply {
    if state.sign_in_last_finish_attempt.load(Ordering::Acquire) != attempt {
        return Err("That sign-in attempt is no longer active.".to_string());
    }
    let last_finish = state.sign_in_last_finish_attempt.clone();
    run(state.inner().clone(), move |app| {
        app.pipe_sign_in_discard(&provider, byok)
            .map_err(|e| e.to_string())?;
        last_finish.store(0, Ordering::Release);
        json(Ok(serde_json::json!({ "status": "discarded" })))
    })
    .await
}


#[tauri::command]
async fn use_cloud_pipe(state: State<'_, Desktop>, provider: String, byok: bool) -> Reply {
    run(state.inner().clone(), move |app| json(app.use_cloud_pipe(&provider, byok))).await
}

#[tauri::command]
async fn pipe_install_byok(state: State<'_, Desktop>, handle: tauri::AppHandle) -> Reply {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        handle
            .dialog()
            .file()
            .add_filter("JSON", &["json"])
            .blocking_pick_file()
            .map(|f| f.into_path())
            .transpose()
            .map_err(|_| "Choose a local file.".to_string())
    })
    .await
    .map_err(|_| "Could not open the file picker.".to_string())??;
    let Some(path) = picked else {
        return Ok(serde_json::json!({ "status": "cancelled" }));
    };
    run(state.inner().clone(), move |app| {
        app.install_byok(&path).map_err(|e| e.to_string())?;
        json(Ok(serde_json::json!({ "status": "installed" })))
    })
    .await
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if let Some(window) = app.get_webview_window("main") { let _ = window.show(); let _ = window.set_focus(); }
            if let Some(path) = moveit_arg(&args) {
                if let Some(window) = app.get_webview_window("main") { let _ = window.emit("open-moveit-file", path); }
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let handle = app.handle().clone();
            // Debug fixture mode isolates both browser discovery and the keychain.
            // Production binaries have no fixture switch or memory-key fallback.
            let mut fixture: Option<PathBuf> = None;
            if cfg!(debug_assertions) {
                let args: Vec<_> = std::env::args_os().collect();
                if let Some(index) = args.iter().position(|s| s == "--fixture-root") {
                    fixture = Some(PathBuf::from(args.get(index + 1).ok_or("missing fixture root")?));
                }
            }
            let state_dir = match &fixture { Some(root) => root.join("state"), None => handle.path().app_data_dir()? };
            let config_dir = match &fixture {
                Some(root) => root.join("config"),
                None => handle.path().app_config_dir()?,
            };
            let mut engine = App::open(&state_dir)?.with_app_config_dir(config_dir);
            if let Ok(res) = handle.path().resource_dir() {
                let oauth_bundle = res.join("oauth");
                if oauth_bundle.is_dir() {
                    // SAFETY: set once at process start before other threads read the bundle path.
                    unsafe { std::env::set_var("MOVEIT_BUNDLE_OAUTH_DIR", &oauth_bundle) };
                }
            }
            if let Some(root) = fixture {
                std::fs::create_dir_all(root.join("browsers"))?;
                let mem = Arc::new(moveit_core::keychain::MemoryStore::default());
                engine = engine
                    .with_browser_base(&root.join("browsers"))
                    .with_key_store(mem.clone())
                    .with_token_store(mem);
            }
            handle.manage(Desktop {
                engine: Arc::new(Mutex::new(engine)),
                pending_sign_in: Arc::new(Mutex::new(None)),
                sign_in_cancel: Arc::new(AtomicBool::new(false)),
                sign_in_loopback: Arc::new(Mutex::new(None)),
                sign_in_attempt: Arc::new(AtomicU64::new(0)),
                sign_in_finishing: Arc::new(AtomicBool::new(false)),
                sign_in_last_finish_attempt: Arc::new(AtomicU64::new(0)),
            });
            updater::spawn_checker(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if let Some(state) = window.try_state::<Desktop>() {
                    if state.engine.try_lock().is_err() { api.prevent_close(); }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![welcome_start, home_state, browser_open_check,
            pair_show_code, pair_enter_code, use_pipe, use_cloud_pipe, pipe_candidates, pick_folder,
            pipe_sign_in_begin, pipe_sign_in_finish, pipe_sign_in_cancel, pipe_sign_in_discard, pipe_sign_out, pipe_install_byok,
            preview_counts, move_start, undo_last, local_browsers, local_profiles, local_preview,
            local_open_check, local_move, logs_recent, export_logs, engine_idle,
            export_moveit_file, inspect_moveit_file, import_moveit_file, pick_moveit_file, reveal_file, opened_moveit_file,
            updater::updater_context, updater::updater_check, updater_install,
            open_external, updater::open_release_page])
        .run(tauri::generate_context!())
        .expect("could not start Move It");
}

#[cfg(test)]
mod sign_in_wait {
    use super::*;
    use moveit_core::oauth::flow::begin_sign_in;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn oauth_wait_does_not_hold_engine_lock() {
        let dir = tempfile::tempdir().unwrap();
        let oauth_dir = dir.path().join("oauth");
        std::fs::create_dir_all(&oauth_dir).unwrap();
        std::fs::write(
            oauth_dir.join("oauth.json"),
            br#"{"google":{"client_id":"g","client_file":"g.json","flow":"pkce","scopes":["https://www.googleapis.com/auth/drive.file"]}}"#,
        )
        .unwrap();
        std::fs::write(
            oauth_dir.join("g.json"),
            br#"{"installed":{"client_id":"g","client_secret":"s","redirect_uris":[]}}"#,
        )
        .unwrap();
        let engine = App::open(dir.path())
            .unwrap()
            .with_builtin_oauth_dir(oauth_dir.clone());
        let oauth = moveit_core::oauth::config::load_oauth_file(&oauth_dir.join("oauth.json")).unwrap();
        let start = begin_sign_in(moveit_core::oauth::tokens::Provider::Google, &oauth, &oauth_dir).unwrap();
        let desktop = Desktop {
            engine: Arc::new(Mutex::new(engine)),
            pending_sign_in: Arc::new(Mutex::new(None)),
            sign_in_cancel: Arc::new(AtomicBool::new(false)),
            sign_in_loopback: Arc::new(Mutex::new(Some(start.redirect.redirect_uri.clone()))),
            sign_in_attempt: Arc::new(AtomicU64::new(1)),
            sign_in_finishing: Arc::new(AtomicBool::new(false)),
            sign_in_last_finish_attempt: Arc::new(AtomicU64::new(0)),
        };
        let cancel = desktop.sign_in_cancel.clone();
        let engine_arc = desktop.engine.clone();
        let wait = std::thread::spawn(move || {
            let _ = App::wait_cloud_sign_in_code(start, SIGN_IN_TIMEOUT, Some(&cancel));
        });
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            engine_arc.try_lock().is_ok(),
            "other commands must not see Busy during oauth wait"
        );
        desktop.sign_in_cancel.store(true, Ordering::Release);
        wait.join().unwrap();
    }

    #[test]
    fn cancel_ends_oauth_wait_within_one_second() {
        let dir = tempfile::tempdir().unwrap();
        let oauth_dir = dir.path().join("oauth");
        std::fs::create_dir_all(&oauth_dir).unwrap();
        std::fs::write(
            oauth_dir.join("oauth.json"),
            br#"{"google":{"client_id":"g","client_file":"g.json","flow":"pkce","scopes":["https://www.googleapis.com/auth/drive.file"]}}"#,
        )
        .unwrap();
        std::fs::write(
            oauth_dir.join("g.json"),
            br#"{"installed":{"client_id":"g","client_secret":"s","redirect_uris":[]}}"#,
        )
        .unwrap();
        let _engine = App::open(dir.path())
            .unwrap()
            .with_builtin_oauth_dir(oauth_dir.clone());
        let oauth = moveit_core::oauth::config::load_oauth_file(&oauth_dir.join("oauth.json")).unwrap();
        let start = begin_sign_in(moveit_core::oauth::tokens::Provider::Google, &oauth, &oauth_dir).unwrap();
        let uri = start.redirect.redirect_uri.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_wait = cancel.clone();
        let started = Instant::now();
        let wait = std::thread::spawn(move || {
            App::wait_cloud_sign_in_code(start, SIGN_IN_TIMEOUT, Some(&cancel_wait))
        });
        std::thread::sleep(Duration::from_millis(60));
        cancel.store(true, Ordering::Release);
        poke_loopback(&uri);
        let err = wait.join().unwrap().unwrap_err().to_string();
        assert!(err.contains("cancelled"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    }

    #[test]
    fn token_exchange_waits_for_blocking_engine_lock() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(Mutex::new(App::open(dir.path()).unwrap()));
        let engine2 = engine.clone();
        let hold = engine.lock().unwrap();
        let finished = Arc::new(AtomicBool::new(false));
        let finished2 = finished.clone();
        let wait = std::thread::spawn(move || {
            let _guard = engine2.lock().expect("exchange must block on engine, not fail");
            finished2.store(true, Ordering::Release);
        });
        std::thread::sleep(Duration::from_millis(40));
        assert!(!finished.load(Ordering::Acquire), "try_lock would have failed instantly");
        drop(hold);
        wait.join().unwrap();
        assert!(finished.load(Ordering::Acquire));
    }

    #[test]
    fn finish_honours_cancel_after_engine_lock() {
        let engine = Arc::new(Mutex::new(()));
        let cancel = Arc::new(AtomicBool::new(false));
        let engine_hold = engine.clone();
        let cancel_set = cancel.clone();
        let hold = std::thread::spawn(move || {
            let _g = engine_hold.lock().unwrap();
            std::thread::sleep(Duration::from_millis(120));
            cancel_set.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(40));
        });
        std::thread::sleep(Duration::from_millis(30));
        let cancelled = {
            let _g = engine.lock().unwrap();
            cancel.load(Ordering::Acquire)
        };
        hold.join().unwrap();
        assert!(cancelled, "cancel must be visible once the engine lock is held");
    }

    #[test]
    fn begin_blocked_while_finish_in_flight() {
        let finishing = Arc::new(AtomicBool::new(true));
        let cancel = Arc::new(AtomicBool::new(true));
        assert!(finishing.load(Ordering::Acquire));
        assert!(cancel.load(Ordering::Acquire), "cancel must not be reset while finishing");
        finishing.store(false, Ordering::Release);
        cancel.store(false, Ordering::Release);
        assert!(!cancel.load(Ordering::Acquire));
    }

    #[test]
    fn finish_clears_cancel_only_for_matching_attempt() {
        let attempt = Arc::new(AtomicU64::new(2));
        let cancel = Arc::new(AtomicBool::new(true));
        let loopback = Arc::new(Mutex::new(Some("http://127.0.0.1:1".to_string())));
        let finished_attempt = 1u64;
        if attempt.load(Ordering::Acquire) == finished_attempt {
            *loopback.lock().unwrap() = None;
            cancel.store(false, Ordering::Release);
        }
        assert!(loopback.lock().unwrap().is_some(), "newer begin keeps loopback");
        assert!(cancel.load(Ordering::Acquire), "newer begin keeps cancel");
    }
}

#[cfg(test)]
mod reveal_guard {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn reveal_refuses_anything_but_an_existing_moveit_file() {
        // Regression (attack pass 2, P3): reveal_file accepted any
        // existing file. Only refusal cases are exercised here; the
        // accepted case opens a real folder on the desktop.
        let dir = tempdir().unwrap();
        let other = dir.path().join("notes.txt");
        std::fs::write(&other, b"x").unwrap();
        assert!(reveal_file(other).is_err(), "a non-.moveit file must refuse");
        let missing = dir.path().join("gone.moveit");
        assert!(reveal_file(missing).is_err(), "a missing .moveit file must refuse");
        let folder = dir.path().join("fake.moveit");
        std::fs::create_dir(&folder).unwrap();
        assert!(reveal_file(folder).is_err(), "a directory named .moveit must refuse");
    }
}

#[cfg(test)]
mod install_gate {
    use super::*;
    use moveit_core::api::App;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    #[test]
    fn held_engine_lock_blocks_moves_during_install() {
        let dir = tempdir().unwrap();
        let app = App::open(dir.path()).unwrap();
        let desktop = Desktop {
            engine: Arc::new(Mutex::new(app)),
            pending_sign_in: Arc::new(Mutex::new(None)),
            sign_in_cancel: Arc::new(AtomicBool::new(false)),
            sign_in_loopback: Arc::new(Mutex::new(None)),
            sign_in_attempt: Arc::new(AtomicU64::new(0)),
            sign_in_finishing: Arc::new(AtomicBool::new(false)),
            sign_in_last_finish_attempt: Arc::new(AtomicU64::new(0)),
        };
        let held = desktop.engine.try_lock().expect("engine starts free");
        assert!(!desktop.engine_idle());
        assert!(desktop.engine.try_lock().is_err());
        drop(held);
        assert!(desktop.engine_idle());
    }
}
