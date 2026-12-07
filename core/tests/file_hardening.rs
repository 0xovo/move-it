//! Regression tests for the v0.1.2 attack pass on the .moveit file mode:
//! FIFO/size guards, empty identity, export overwrite, password-word
//! classification, and header-count cross-checks. Adapted from the
//! attacker's uncommitted proofs in worktrees/file-attack1.

use std::path::{Path, PathBuf};

use moveit_core::api::App;
use moveit_core::cookies::{self, Cookie, Keys};
use moveit_core::filepkg;
use moveit_core::logins::{self, Login};
use moveit_core::oscrypt::{HostTag, LinuxPrefix, Lock};
use moveit_core::sealed::Payload;
use serde_json::{json, Map};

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
fn pin() {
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
        &[login("alice", "pw-a", 100)],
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
fn bare_payload(profile: &str, browser: &str) -> Payload {
    let mut m = Map::new();
    m.insert("v".into(), json!(2));
    m.insert("origin".into(), json!("device-a"));
    m.insert("profile_name".into(), json!(profile));
    m.insert("profile_browser".into(), json!(browser));
    m.insert("profile_slot".into(), json!("Default"));
    m.insert("cookies".into(), json!([]));
    Payload { manifest: m, ext_files: Default::default(), ext_bins: Default::default(), bookmarks: None }
}

// Finding 2: FIFO must refuse immediately, never block on read.
#[cfg(unix)]
#[test]
fn inspect_and_import_on_a_fifo_refuse_instead_of_blocking() {
    pin();
    let t = tempfile::tempdir().unwrap();
    let prof = t.path().join("prof");
    planted_profile(&prof);
    let fifo = t.path().join("evil.moveit");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    let mut a = app(&t.path().join("state"), &prof, "dev");
    // If the guard regresses this call blocks forever and the suite times
    // out, which is the failure signal the attack proof used (3s channel).
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r1 = a.inspect_moveit_file(&fifo).map(|_| ()).map_err(|e| e.to_string());
        let r2 = a.import_moveit_file(&fifo, "pw", "brave", &mut |_| {}).map(|_| ()).map_err(|e| e.to_string());
        let _ = tx.send((r1, r2));
    });
    let (r1, r2) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("inspect/import blocked on a FIFO");
    assert!(r1.is_err(), "inspect of a FIFO must refuse");
    assert!(r2.is_err(), "import of a FIFO must refuse");
}

// Finding 2: an oversize (sparse) file refuses by name of the cap, unread.
#[test]
fn inspect_of_an_oversize_file_refuses_and_names_the_limit() {
    pin();
    let t = tempfile::tempdir().unwrap();
    let prof = t.path().join("prof");
    planted_profile(&prof);
    let big = t.path().join("big.moveit");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(moveit_core::api::MAX_MOVEIT_FILE_BYTES + 1).unwrap();
    drop(f);
    let mut a = app(&t.path().join("state"), &prof, "dev");
    let err = a.inspect_moveit_file(&big).unwrap_err();
    assert!(format!("{err}").contains("4 GiB"), "{err}");
    // A directory is not a regular file either.
    assert!(a.inspect_moveit_file(t.path()).is_err());
}

// Finding 3: a blank-identity package cannot be sealed, and cannot land.
#[test]
fn empty_identity_package_is_refused() {
    assert!(filepkg::seal_package(&bare_payload("", ""), "pw").is_err());
    assert!(filepkg::seal_package(&bare_payload("Work", ""), "pw").is_err());
    assert!(filepkg::seal_package(&bare_payload("", "brave"), "pw").is_err());
}

// Finding 7: a second export to the same folder refuses and the first
// file survives byte for byte.
#[test]
fn export_refuses_to_overwrite_an_existing_file() {
    pin();
    let t = tempfile::tempdir().unwrap();
    let prof_a = t.path().join("prof-a");
    planted_profile(&prof_a);
    let dest = t.path().join("carry");
    std::fs::create_dir(&dest).unwrap();
    let mut a = app(&t.path().join("state-a"), &prof_a, "device-a");
    let first = a.export_moveit_file("brave", "Default", &dest, "pw-one").unwrap();
    let first_bytes = std::fs::read(dest.join(&first.file_name)).unwrap();
    let err = a.export_moveit_file("brave", "Default", &dest, "pw-two").unwrap_err();
    assert!(format!("{err}").contains(&first.file_name), "{err}");
    assert!(format!("{err}").contains("already exists"), "{err}");
    assert_eq!(std::fs::read(dest.join(&first.file_name)).unwrap(), first_bytes);
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 1);
    // After the person removes the old file, re-export works again.
    std::fs::remove_file(dest.join(&first.file_name)).unwrap();
    assert!(a.export_moveit_file("brave", "Default", &dest, "pw-two").is_ok());
}

// Finding 5: with the CORRECT password, a landing error carrying the word
// "Password" (any case) must not leave import_moveit_file containing it;
// neither may an IO error on a path containing "passwords". The genuine
// wrong-password refusal keeps the word, exactly as before.
#[test]
fn only_the_wrong_password_refusal_names_password() {
    pin();
    let t = tempfile::tempdir().unwrap();
    let prof_b = t.path().join("prof-b");
    fresh_profile(&prof_b);
    let mut p = bare_payload("Work", "brave");
    p.manifest.insert(
        "extensions".into(),
        json!({"files": [
            {"path": "Local Extension Settings/PasswordResetTool/../evil", "size": 0, "sha256": "00"}
        ]}),
    );
    let bytes = filepkg::seal_package(&p, "correct-pw").unwrap();
    let file = t.path().join("work-brave.moveit");
    std::fs::write(&file, &bytes).unwrap();
    let mut b = app(&t.path().join("state-b"), &prof_b, "device-b");
    let err = b.import_moveit_file(&file, "correct-pw", "brave", &mut |_| {}).unwrap_err();
    let msg = format!("{err}");
    assert!(
        !msg.to_lowercase().contains("password"),
        "correct-password landing error leaked the word: {msg}"
    );
    // IO error on a path containing "passwords".
    let missing = t.path().join("passwords").join("gone.moveit");
    let err2 = b.import_moveit_file(&missing, "pw", "brave", &mut |_| {}).unwrap_err();
    assert!(
        !format!("{err2}").to_lowercase().contains("password"),
        "io error leaked the word: {err2}"
    );
    // The genuine refusal is untouched.
    let err3 = b.import_moveit_file(&file, "wrong-pw", "brave", &mut |_| {}).unwrap_err();
    assert_eq!(
        format!("{err3}"),
        "that password does not open this file; check it and try again"
    );
}

// Attack pass 2, P2: importing a missing file at a path with multi-byte
// chars before a "passwords" segment panicked the password-word scrub
// with a char-boundary error. It must return a scrubbed error instead.
#[test]
fn import_missing_file_at_unicode_passwords_path_does_not_panic() {
    pin();
    let t = tempfile::tempdir().unwrap();
    let prof = t.path().join("prof");
    fresh_profile(&prof);
    let mut b = app(&t.path().join("state-b"), &prof, "device-b");
    let missing = t.path().join("aéééé").join("passwords").join("gone.moveit");
    let err = b.import_moveit_file(&missing, "pw", "brave", &mut |_| {}).unwrap_err();
    assert!(
        !format!("{err}").to_lowercase().contains("password"),
        "scrubbed error leaked the word: {err}"
    );
}

// Attack pass 2, P3: the export publish must never replace a target,
// including one planted after the export's existence checks. The
// no-replace publish primitive is unit-tested in util; here the full
// export path is checked for temp leftovers after a refused re-export.
#[test]
fn export_publish_leaves_no_temp_files() {
    pin();
    let t = tempfile::tempdir().unwrap();
    let prof_a = t.path().join("prof-a");
    planted_profile(&prof_a);
    let dest = t.path().join("carry");
    std::fs::create_dir(&dest).unwrap();
    let mut a = app(&t.path().join("state-a"), &prof_a, "device-a");
    let first = a.export_moveit_file("brave", "Default", &dest, "pw-one").unwrap();
    assert!(a.export_moveit_file("brave", "Default", &dest, "pw-two").is_err());
    let names: Vec<String> = std::fs::read_dir(&dest)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec![first.file_name]);
}

// Finding 8: header counts edited after sealing refuse at import, even
// with the correct password.
#[test]
fn tampered_header_counts_do_not_import() {
    pin();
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
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    v["counts"] = json!({"cookies": 0, "logins": 0, "passwords": 0, "history": 0, "bookmarks": 0, "extensions": 0});
    std::fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();
    let mut b = app(&t.path().join("state-b"), &prof_b, "device-b");
    // Inspect still shows the (lying) header; opening refuses.
    assert!(b.inspect_moveit_file(&file).is_ok());
    assert!(b.import_moveit_file(&file, "pw", "brave", &mut |_| {}).is_err());
}
