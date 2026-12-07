//! The file transport mode (api.rs `export_file` / `inspect_file` /
//! `import_file`) exercised the way the shell will use it: a fixture profile
//! sealed into one .moveit file under a password, the file renamed on the way,
//! and opened on another app state, where it lands as its own new profile.

use std::path::{Path, PathBuf};

use moveit_core::api::{App, UndoOutcome};
use moveit_core::cookies::{self, Cookie, Keys};
use moveit_core::logins::{self, Login};
use moveit_core::oscrypt::{HostTag, LinuxPrefix, Lock};

const COOKIES_SCHEMA: &str = "CREATE TABLE cookies (
    creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL, value TEXT NOT NULL DEFAULT '', encrypted_value BLOB NOT NULL DEFAULT '',
    path TEXT NOT NULL, expires_utc INTEGER NOT NULL DEFAULT 0, is_secure INTEGER NOT NULL DEFAULT 0,
    is_httponly INTEGER NOT NULL DEFAULT 0, last_access_utc INTEGER NOT NULL DEFAULT 0,
    has_expires INTEGER NOT NULL DEFAULT 1, is_persistent INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 1, samesite INTEGER NOT NULL DEFAULT -1,
    source_scheme INTEGER NOT NULL DEFAULT 0, source_port INTEGER NOT NULL DEFAULT -1,
    last_update_utc INTEGER NOT NULL DEFAULT 0, source_type INTEGER NOT NULL DEFAULT 0,
    has_cross_site_ancestor INTEGER NOT NULL DEFAULT 1);
    CREATE UNIQUE INDEX cookies_unique_index ON cookies (host_key, top_frame_site_key, name, path);";

const HISTORY_SCHEMA: &str = "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
    INSERT INTO meta VALUES('version','22');
    CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR,
        visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
        last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
    CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL,
        from_visit INTEGER, transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER,
        visit_duration INTEGER DEFAULT 0 NOT NULL);";

const LOGINS_SCHEMA: &str = "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
    INSERT INTO meta VALUES('version','35');
    CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR,
        username_value VARCHAR, password_element VARCHAR, password_value BLOB DEFAULT '',
        date_created INTEGER NOT NULL, date_last_used INTEGER NOT NULL, date_password_modified INTEGER NOT NULL,
        signon_realm VARCHAR NOT NULL, times_used INTEGER NOT NULL, form_data BLOB, date_received INTEGER,
        shared_preference INTEGER NOT NULL DEFAULT 0, submission_event INTEGER NOT NULL DEFAULT 0,
        sender_email VARCHAR, sender_name VARCHAR, date_sender_notice_sent INTEGER DEFAULT 0,
        keychain_identifier VARCHAR DEFAULT '', id INTEGER PRIMARY KEY AUTOINCREMENT, scheme INTEGER DEFAULT 0 NOT NULL,
        possible_username_pairs BLOB, moving_blocked_for BLOB, version INTEGER NOT NULL DEFAULT 0,
        encrypted_date_created BLOB DEFAULT '', encrypted_date_last_used BLOB DEFAULT '',
        encrypted_date_password_modified BLOB DEFAULT '', federation_url VARCHAR DEFAULT '', skip_zero_click INTEGER,
        generation_upload_status INTEGER DEFAULT 0, form_fetcher_path VARCHAR,
        date_received_is_readonly INTEGER NOT NULL DEFAULT 0, date_created_is_readonly INTEGER NOT NULL DEFAULT 0,
        possible_observer_handles BLOB);
    CREATE INDEX logins_signon ON logins (signon_realm);";

fn make_db(path: &Path, schema: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let con = rusqlite::Connection::open(path).unwrap();
    con.execute_batch(schema).unwrap();
}

fn keys() -> Keys {
    Keys::Cbc { lock: Lock::linux("peanuts", LinuxPrefix::V10), from_libsecret_v2: false }
}

fn pin_browser_password() {
    std::env::set_var("MOVEIT_LINUX_PASSWORD", "peanuts");
    std::env::set_var("XDG_CONFIG_HOME", "/tmp/moveit-test-empty-xdg");
}

fn fresh_profile(dir: &Path) {
    make_db(&dir.join("Default/Cookies"), COOKIES_SCHEMA);
    make_db(&dir.join("Default/History"), HISTORY_SCHEMA);
    make_db(&dir.join("Default/Login Data"), LOGINS_SCHEMA);
}

fn login(user: &str, pw: &str, created: i64) -> Login {
    Login {
        origin_url: "https://example.com/".into(),
        action_url: "https://example.com/login".into(),
        username_value: user.into(),
        password_value: pw.into(),
        date_created: created,
        date_last_used: created,
        times_used: 1,
        signon_realm: "https://example.com".into(),
        date_password_modified: created,
    }
}

fn store_for(state: &Path) -> std::sync::Arc<moveit_core::keychain::MemoryStore> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    static STORES: OnceLock<Mutex<HashMap<PathBuf, Arc<moveit_core::keychain::MemoryStore>>>> =
        OnceLock::new();
    let map = STORES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map.lock().unwrap();
    map.entry(state.to_path_buf())
        .or_insert_with(|| Arc::new(moveit_core::keychain::MemoryStore::default()))
        .clone()
}

fn app(state: &Path, profile: &Path, device: &str) -> App {
    let mut a = App::open(state)
        .unwrap()
        .with_key_store(store_for(state))
        .with_browser_base(Path::new("/tmp/moveit-test-empty-xdg"))
        .with_profile("brave", profile);
    a.set_device_name(device).unwrap();
    a
}

fn planted_profile(dir: &Path) {
    fresh_profile(dir);
    logins::import(
        &dir.join("Default/Login Data"),
        &[login("alice", "pw-a", 100), login("bob", "pw-b", 200)],
        &keys(),
        HostTag::Without,
    )
    .unwrap();
    let ck = Cookie {
        host: ".example.com".into(),
        name: "sess".into(),
        path: "/".into(),
        value: "v1".into(),
        expires_utc: 0,
        creation_utc: 100,
        last_access_utc: 100,
        is_secure: 1,
        is_httponly: 0,
        samesite: -1,
        last_update_utc: Some(100),
        top_frame_site_key: String::new(),
    };
    cookies::import(&dir.join("Default/Cookies"), &[ck], &keys()).unwrap();
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn export_import_round_trip_lands_a_new_profile_and_undoes() {
    pin_browser_password();
    let t = tempfile::tempdir().unwrap();
    let prof_a = t.path().join("prof-a");
    planted_profile(&prof_a);
    let prof_b = t.path().join("prof-b");
    fresh_profile(&prof_b);

    let dest = t.path().join("carry");
    std::fs::create_dir(&dest).unwrap();
    let mut a = app(&t.path().join("state-a"), &prof_a, "device-a");
    let exported = a.export_moveit_file("brave", "Default", &dest, "file-pw").unwrap();
    assert_eq!(exported.browser, "brave");
    assert_eq!(exported.folder, dest.to_string_lossy());
    assert!(exported.size_bytes > 0);
    assert!(exported.file_name.ends_with("-brave.moveit"), "{}", exported.file_name);
    // Exactly one file, exactly where the export was pointed.
    assert_eq!(dir_names(&dest), vec![exported.file_name.clone()]);
    assert_eq!(exported.path, dest.join(&exported.file_name).to_string_lossy());

    // The file is renamed on the way; its identity comes from inside it.
    let renamed = t.path().join("whatever-it-was-called.moveit");
    std::fs::rename(dest.join(&exported.file_name), &renamed).unwrap();

    let mut b = app(&t.path().join("state-b"), &prof_b, "device-b");
    let info = b.inspect_moveit_file(&renamed).unwrap();
    assert_eq!(info.profile_name, exported.profile_name);
    assert_eq!(info.browser, "brave");
    assert_eq!(info.logins, 2);
    assert_eq!(info.passwords, 2);
    assert_eq!(info.cookies, 1);
    assert!(info.sealed_at_unix > 0);

    let report = b.import_moveit_file(&renamed, "file-pw", "brave", &mut |_| {}).unwrap();
    assert_eq!(report.boxes_read, 1);
    assert_eq!(report.logins, 2);
    assert_eq!(report.cookies, 1);
    assert_eq!(report.routes.len(), 1);
    let route = &report.routes[0];
    assert!(route.created, "a file lands as its own new profile");
    let slot = route.into_profile.clone().expect("the route names the landed profile");
    assert_ne!(slot, "Default");

    // The payload arrived identical: the same logins, readable in the new
    // profile, and the profile B already had is untouched.
    let found = logins::export(&prof_b.join(&slot).join("Login Data"), &keys()).unwrap();
    assert_eq!(found.len(), 2);
    assert!(found.iter().any(|l| l.username_value == "alice" && l.password_value == "pw-a"));
    assert!(found.iter().any(|l| l.username_value == "bob" && l.password_value == "pw-b"));
    assert!(logins::export(&prof_b.join("Default/Login Data"), &keys()).unwrap().is_empty());

    // The landing left a backup and an undo point, like a box open does.
    assert!(b.home_state().unwrap().can_undo);
    assert_eq!(b.undo_last(false).unwrap(), UndoOutcome::Done);
    assert!(!prof_b.join(&slot).exists(), "undo takes the created profile back out");
}

#[test]
fn wrong_password_import_writes_nothing() {
    pin_browser_password();
    let t = tempfile::tempdir().unwrap();
    let prof_a = t.path().join("prof-a");
    planted_profile(&prof_a);
    let prof_b = t.path().join("prof-b");
    fresh_profile(&prof_b);
    let dest = t.path().join("carry");
    std::fs::create_dir(&dest).unwrap();
    let mut a = app(&t.path().join("state-a"), &prof_a, "device-a");
    let exported = a.export_moveit_file("brave", "Default", &dest, "right-pw").unwrap();
    let file = dest.join(&exported.file_name);
    let bytes_before = std::fs::read(&file).unwrap();

    let mut b = app(&t.path().join("state-b"), &prof_b, "device-b");
    let before = dir_names(&prof_b);
    let err = b.import_moveit_file(&file, "wrong-pw", "brave", &mut |_| {}).unwrap_err();
    assert!(format!("{err}").contains("password"), "the shell matches on the word: {err}");
    assert_eq!(dir_names(&prof_b), before, "nothing was written");
    assert_eq!(std::fs::read(&file).unwrap(), bytes_before, "the file is unharmed");
    assert!(!b.home_state().unwrap().can_undo);
}

#[test]
fn tampered_header_does_not_import() {
    pin_browser_password();
    let t = tempfile::tempdir().unwrap();
    let prof_a = t.path().join("prof-a");
    planted_profile(&prof_a);
    let prof_b = t.path().join("prof-b");
    fresh_profile(&prof_b);
    let dest = t.path().join("carry");
    std::fs::create_dir(&dest).unwrap();
    let mut a = app(&t.path().join("state-a"), &prof_a, "device-a");
    let exported = a.export_moveit_file("brave", "Default", &dest, "pw").unwrap();
    let file = dest.join(&exported.file_name);
    // Rewrite the readable label to name a different profile.
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    v["profile"] = serde_json::json!("Someone Else");
    std::fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();

    let mut b = app(&t.path().join("state-b"), &prof_b, "device-b");
    let before = dir_names(&prof_b);
    assert!(b.import_moveit_file(&file, "pw", "brave", &mut |_| {}).is_err());
    assert_eq!(dir_names(&prof_b), before, "nothing was written");
}

#[test]
fn export_honours_the_destination_exactly_and_refuses_unusable_ones() {
    pin_browser_password();
    let t = tempfile::tempdir().unwrap();
    let prof_a = t.path().join("prof-a");
    planted_profile(&prof_a);
    let mut a = app(&t.path().join("state-a"), &prof_a, "device-a");

    // Missing folder: refuse, and do not create it or write anywhere else.
    let missing = t.path().join("not-there");
    assert!(a.export_moveit_file("brave", "Default", &missing, "pw").is_err());
    assert!(!missing.exists());

    // A file is not a folder.
    let a_file = t.path().join("a-file");
    std::fs::write(&a_file, b"x").unwrap();
    assert!(a.export_moveit_file("brave", "Default", &a_file, "pw").is_err());

    // A folder that cannot be written to: refuse, leave it empty.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro = t.path().join("read-only");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = a.export_moveit_file("brave", "Default", &ro, "pw").unwrap_err();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(format!("{err}").contains("cannot save the file"), "{err}");
        assert!(dir_names(&ro).is_empty(), "nothing was written");
    }

    // A nested chosen folder is honoured exactly.
    let nested = t.path().join("deep/nested/carry");
    std::fs::create_dir_all(&nested).unwrap();
    let exported = a.export_moveit_file("brave", "Default", &nested, "pw").unwrap();
    assert_eq!(dir_names(&nested), vec![exported.file_name.clone()]);
    assert_eq!(exported.path, nested.join(&exported.file_name).to_string_lossy());
}
