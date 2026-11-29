mod common;

use clap::CommandFactory;
use common::*;
use std::path::Path;
use vwctl::api::TwoFactor;
use vwctl::config::Settings;
use vwctl::crypto::EncString;
use vwctl::error::VwError;
use vwctl::policy::AccessPolicy;
use vwctl::vault::exec::{EnvMapping, ExecOptions};
use vwctl::vault::items::{FieldInput, ItemInput};
use vwctl::vault::orgs::MemberCollection;
use vwctl::vault::sends::{receive_send, SendInput};
use vwctl::vault::{ItemFilter, Vault};
use zeroize::Zeroizing;

async fn login(mock: &Mock, dir: &Path) -> Vault {
    Vault::login_with_password(&mock.settings(dir), EMAIL, PASSWORD, None, false)
        .await
        .expect("login")
        .vault
}

fn names(v: &Vault, filter: &ItemFilter) -> Vec<String> {
    let mut n: Vec<String> = v.list_summaries(filter).unwrap().into_iter().map(|s| s.name).collect();
    n.sort();
    n
}

fn login_input(name: &str, password: &str) -> ItemInput {
    ItemInput {
        item_type: Some("login".into()),
        name: Some(name.into()),
        username: Some("bob".into()),
        password: Some(password.into()),
        ..Default::default()
    }
}

fn echo_env(var: &str) -> (String, Vec<String>) {
    if cfg!(windows) {
        ("cmd".into(), vec!["/C".into(), format!("echo %{var}%")])
    } else {
        ("sh".into(), vec!["-c".into(), format!("echo ${var}")])
    }
}

fn exec(program: String, args: Vec<String>) -> ExecOptions {
    ExecOptions {
        program,
        args,
        capture: true,
        scrub: true,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------------------------
// authentication & sync
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn login_sync_and_decrypt_all_item_types() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let v = login(&mock, dir.path()).await;

    assert_eq!(
        names(&v, &ItemFilter::default()),
        ["Deploy key", "GitHub", "Me", "Shared DB", "Visa", "Wifi"]
    );
    let types: std::collections::HashMap<String, String> = v
        .list_summaries(&ItemFilter::default())
        .unwrap()
        .into_iter()
        .map(|s| (s.name, s.type_name))
        .collect();
    assert_eq!(types["GitHub"], "login");
    assert_eq!(types["Wifi"], "note");
    assert_eq!(types["Visa"], "card");
    assert_eq!(types["Me"], "identity");
    assert_eq!(types["Deploy key"], "ssh-key");

    let gh = v.get_item("GitHub", false).unwrap();
    let login = gh.cipher.login.as_ref().unwrap();
    assert_eq!(login.username.as_deref(), Some("alice"));
    assert_eq!(login.password.as_deref(), Some("Gh-Pass-1!"));
    assert_eq!(login.uris[0].uri.as_deref(), Some("https://github.com/login"));
    assert_eq!(gh.folder_name.as_deref(), Some("Work"));
    assert!(gh.cipher.favorite);
    assert_eq!(gh.cipher.fields[0].name.as_deref(), Some("api token"));
    assert_eq!(gh.cipher.fields[0].value.as_deref(), Some("ghp_supersecrettoken"));

    // organization item protected with a per-item key
    let db = v.get_item("Shared DB", false).unwrap();
    assert_eq!(db.organization_name.as_deref(), Some("Acme Corp"));
    assert_eq!(db.collection_names, ["Engineering"]);
    assert_eq!(db.cipher.login.as_ref().unwrap().username.as_deref(), Some("dbadmin"));
    assert!(db.cipher.key.is_none(), "wrapped item keys must never be exposed");

    assert_eq!(v.get_item("Visa", false).unwrap().cipher.card.unwrap().number.as_deref(), Some("4111111111111111"));
    assert_eq!(v.get_item("Me", false).unwrap().cipher.identity.unwrap().ssn.as_deref(), Some("078-05-1120"));
    assert!(v.get_item("Deploy key", false).unwrap().cipher.ssh_key.unwrap().private_key.unwrap().contains("OPENSSH"));
    assert!(v.get_item("Wifi", false).unwrap().cipher.notes.unwrap().contains("wifi-secret-123"));

    // trash is separate
    assert_eq!(v.list_trash().unwrap().len(), 1);
    assert!(matches!(v.get_item("Old account", false), Err(VwError::NotFound(_))));
    assert!(v.get_item("Old account", true).is_ok());

    // folders, orgs, collections
    let folders: Vec<String> = v.list_folders().into_iter().map(|f| f.name).collect();
    assert_eq!(folders, ["Personal", "Work"]);
    let orgs = v.list_orgs();
    assert_eq!((orgs[0].name.as_str(), orgs[0].role.as_str(), orgs[0].status.as_str()), ("Acme Corp", "owner", "confirmed"));
    let cols = v.list_collections(None).unwrap();
    assert_eq!(cols[0].name, "Engineering");
    assert_eq!(cols[0].organization_name.as_deref(), Some("Acme Corp"));

    let status = v.status();
    assert_eq!(status["items"], 6);
    assert_eq!(status["email"], EMAIL);
}

#[tokio::test]
async fn filters_find_the_right_items() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let v = login(&mock, dir.path()).await;
    let f = |f: ItemFilter| names(&v, &f);
    assert_eq!(f(ItemFilter { search: Some("git".into()), ..Default::default() }), ["GitHub"]);
    assert_eq!(f(ItemFilter { search: Some("ALICE".into()), ..Default::default() }), ["GitHub"]);
    assert_eq!(f(ItemFilter { url: Some("github.com".into()), ..Default::default() }), ["GitHub"]);
    assert_eq!(f(ItemFilter { folder: Some("work".into()), ..Default::default() }), ["GitHub"]);
    assert_eq!(f(ItemFilter { folder: Some("none".into()), ..Default::default() }).len(), 5);
    assert_eq!(f(ItemFilter { organization: Some("Acme Corp".into()), ..Default::default() }), ["Shared DB"]);
    assert_eq!(f(ItemFilter { collection: Some("Engineering".into()), ..Default::default() }), ["Shared DB"]);
    assert_eq!(f(ItemFilter { item_type: Some(3), ..Default::default() }), ["Visa"]);
    assert_eq!(f(ItemFilter { favorites_only: true, ..Default::default() }), ["GitHub"]);
    assert_eq!(f(ItemFilter { trash: true, ..Default::default() }), ["Old account"]);
    assert!(v.list_summaries(&ItemFilter { folder: Some("nope".into()), ..Default::default() }).is_err());
    // lookups: id, exact name, unique partial name
    assert!(v.get_item("cipher-1", false).is_ok());
    assert!(v.get_item("github", false).is_ok());
    assert!(v.get_item("Shared", false).is_ok());
    assert!(matches!(v.get_item("", false), Err(VwError::Invalid(_))));
}

#[tokio::test]
async fn wrong_master_password_is_rejected() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let err = Vault::login_with_password(&mock.settings(dir.path()), EMAIL, "wrong password", None, false)
        .await
        .err()
        .expect("must fail");
    assert!(matches!(err, VwError::Auth(_)), "{err}");
}

#[tokio::test]
async fn two_factor_flow() {
    let mock = Mock::start().await;
    mock.st.lock().unwrap().require_2fa = true;
    let dir = tempfile::tempdir().unwrap();
    let s = mock.settings(dir.path());
    let err = Vault::login_with_password(&s, EMAIL, PASSWORD, None, false).await.err().unwrap();
    assert!(matches!(err, VwError::TwoFactorRequired(ref p) if p == &[0]), "{err}");
    let bad = TwoFactor { provider: 0, token: "000000".into(), remember: false };
    assert!(matches!(
        Vault::login_with_password(&s, EMAIL, PASSWORD, Some(bad), false).await.err().unwrap(),
        VwError::Auth(_)
    ));
    let good = TwoFactor { provider: 0, token: "123456".into(), remember: false };
    assert!(Vault::login_with_password(&s, EMAIL, PASSWORD, Some(good), false).await.is_ok());
    Vault::request_email_two_factor(&s, EMAIL, PASSWORD).await.unwrap();
}

#[tokio::test]
async fn api_key_login_and_transparent_reauth() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let s = mock.api_key_settings(dir.path());
    let mut v = Vault::login_with_api_key(&s, API_CLIENT_ID, API_CLIENT_SECRET, None, PASSWORD, false)
        .await
        .unwrap()
        .vault;
    assert_eq!(v.email(), EMAIL, "e-mail is discovered from the profile");
    assert_eq!(names(&v, &ItemFilter::default()).len(), 6);

    // expire the token: the client must log in again with the API key
    mock.st.lock().unwrap().expire_once = true;
    v.sync().await.unwrap();
    let token_calls = mock.calls().iter().filter(|c| c.as_str() == "POST /identity/connect/token").count();
    assert_eq!(token_calls, 2);

    let err = Vault::login_with_api_key(&s, API_CLIENT_ID, "wrong", None, PASSWORD, false).await.err().unwrap();
    assert!(matches!(err, VwError::Auth(_)), "{err}");
    let err = Vault::login_with_api_key(&s, API_CLIENT_ID, API_CLIENT_SECRET, None, "wrong pw", false).await.err().unwrap();
    assert!(matches!(err, VwError::Auth(_)), "{err}");
}

#[tokio::test]
async fn password_login_refreshes_with_refresh_token() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    mock.st.lock().unwrap().expire_once = true;
    v.sync().await.unwrap();
    let calls = mock.calls();
    assert_eq!(calls.iter().filter(|c| c.as_str() == "POST /identity/connect/token").count(), 2);
    assert!(calls.iter().any(|c| c == "GET /api/sync"));
}

#[tokio::test]
async fn session_key_unlock_lock_and_logout() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let base = mock.settings(dir.path());
    let out = Vault::login_with_password(&base, EMAIL, PASSWORD, None, true).await.unwrap();
    let session = out.session_key.clone();
    drop(out);
    assert!(dir.path().join("state.json").exists());
    let state_text = std::fs::read_to_string(dir.path().join("state.json")).unwrap();
    assert!(!state_text.contains(PASSWORD));
    assert!(!state_text.contains(&session));

    // session key only
    let by_session = Settings {
        server: None,
        master_password: None,
        session: Some(Zeroizing::new(session.clone())),
        config_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let v = Vault::open(&by_session, AccessPolicy::default(), false).await.unwrap();
    assert_eq!(v.get_field("GitHub", "password").unwrap(), "Gh-Pass-1!");
    // offline mode uses the cache without any network call
    let before = mock.calls().len();
    let off = Vault::open(&by_session, AccessPolicy::default(), true).await.unwrap();
    assert_eq!(off.get_field("GitHub", "username").unwrap(), "alice");
    assert_eq!(mock.calls().len(), before);

    // master password only (no session)
    let by_pw = Settings {
        master_password: Some(Zeroizing::new(PASSWORD.into())),
        config_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    assert!(Vault::open(&by_pw, AccessPolicy::default(), false).await.is_ok());
    let wrong_pw = Settings {
        master_password: Some(Zeroizing::new("nope".into())),
        config_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    assert!(matches!(Vault::open(&wrong_pw, AccessPolicy::default(), false).await.err().unwrap(), VwError::Auth(_)));
    let bad_session = Settings {
        session: Some(Zeroizing::new("AAAA".into())),
        config_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    assert!(matches!(Vault::open(&bad_session, AccessPolicy::default(), false).await.err().unwrap(), VwError::Auth(_)));
    let nothing = Settings { config_dir: Some(dir.path().to_path_buf()), ..Default::default() };
    assert!(matches!(Vault::open(&nothing, AccessPolicy::default(), false).await.err().unwrap(), VwError::Locked(_)));

    // lock removes the session; unlock issues a new one
    Vault::lock(&base).unwrap();
    assert!(matches!(Vault::open(&by_session, AccessPolicy::default(), false).await.err().unwrap(), VwError::Locked(_)));
    let fresh = Vault::unlock_with_password(&base, PASSWORD).await.unwrap();
    assert_ne!(fresh, session);
    let again = Settings { session: Some(Zeroizing::new(fresh)), ..by_session.clone() };
    assert!(Vault::open(&again, AccessPolicy::default(), false).await.is_ok());
    assert!(Vault::unlock_with_password(&base, "wrong").await.is_err());

    // logout deletes everything
    Vault::logout(&base).unwrap();
    assert!(matches!(Vault::open(&again, AccessPolicy::default(), false).await.err().unwrap(), VwError::Locked(_)));
}

#[tokio::test]
async fn environment_only_login_is_not_persisted() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let s = mock.api_key_settings(dir.path());
    let v = Vault::open(&s, AccessPolicy::default(), false).await.unwrap();
    assert_eq!(names(&v, &ItemFilter::default()).len(), 6);
    assert!(!dir.path().join("state.json").exists());
    // password based env login
    let s2 = Settings {
        server: Some(mock.base.clone()),
        email: Some(EMAIL.into()),
        master_password: Some(Zeroizing::new(PASSWORD.into())),
        config_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    assert!(Vault::open(&s2, AccessPolicy::default(), false).await.is_ok());
    // nothing configured
    let s3 = Settings { config_dir: Some(dir.path().to_path_buf()), ..Default::default() };
    assert!(matches!(Vault::open(&s3, AccessPolicy::default(), false).await.err().unwrap(), VwError::Locked(_)));
}

// ---------------------------------------------------------------------------------------------
// items
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn item_crud_lifecycle() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;

    let mut input = login_input("New site", "P@ssw0rd-Initial");
    input.uris = Some(vec!["https://new.example".into()]);
    input.totp = Some("JBSWY3DPEHPK3PXP".into());
    input.folder = Some("Work".into());
    input.notes = Some("hello".into());
    input.favorite = Some(true);
    input.fields = Some(vec![FieldInput { name: "pin".into(), value: "4242".into(), hidden: true }]);
    let created = v.create_item(&input).await.unwrap();
    let id = created.cipher.id.clone().unwrap();
    assert_eq!(created.folder_name.as_deref(), Some("Work"));
    assert!(created.cipher.favorite);
    assert_eq!(created.cipher.fields[0].field_type, 1);

    // the server only ever sees ciphertext
    let raw = mock.cipher(&id).unwrap().to_string();
    assert!(!raw.contains("P@ssw0rd-Initial") && !raw.contains("bob") && !raw.contains("New site"));
    let bodies = mock.all_bodies();
    assert!(!bodies.contains("P@ssw0rd-Initial") && !bodies.contains(PASSWORD));

    // edit: password history + custom field upsert
    let edit = ItemInput {
        name: Some("New site 2".into()),
        password: Some("P@ssw0rd-Second".into()),
        fields: Some(vec![FieldInput { name: "pin".into(), value: "1111".into(), hidden: true }]),
        ..Default::default()
    };
    let edited = v.edit_item(&id, &edit).await.unwrap();
    assert_eq!(edited.cipher.name.as_deref(), Some("New site 2"));
    assert_eq!(edited.cipher.password_history.len(), 1);
    assert_eq!(edited.cipher.password_history[0].password.as_deref(), Some("P@ssw0rd-Initial"));
    assert_eq!(edited.cipher.fields.len(), 1);
    assert_eq!(edited.cipher.login.as_ref().unwrap().username.as_deref(), Some("bob"), "untouched fields stay");
    assert_eq!(edited.cipher.notes.as_deref(), Some("hello"));

    // field access
    assert_eq!(v.get_field(&id, "password").unwrap(), "P@ssw0rd-Second");
    assert_eq!(v.get_field("New site 2", "USERNAME").unwrap(), "bob");
    assert_eq!(v.get_field(&id, "pin").unwrap(), "1111");
    assert_eq!(v.get_field(&id, "uri").unwrap(), "https://new.example");
    assert_eq!(v.get_field(&id, "totpCode").unwrap().len(), 6);
    assert_eq!(v.get_totp(&id).unwrap().code.len(), 6);
    assert!(matches!(v.get_field(&id, "nonexistent"), Err(VwError::NotFound(_))));
    assert!(matches!(v.get_totp("GitHub").and(v.get_totp("Wifi")), Err(VwError::NotFound(_))));

    // clear a value and remove a field
    let cleared = v
        .edit_item(&id, &ItemInput { notes: Some(String::new()), remove_fields: Some(vec!["PIN".into()]), ..Default::default() })
        .await
        .unwrap();
    assert!(cleared.cipher.notes.is_none());
    assert!(cleared.cipher.fields.is_empty());

    // move between folders
    assert_eq!(v.move_item(&id, "Personal").await.unwrap().folder_name.as_deref(), Some("Personal"));
    assert_eq!(v.move_item(&id, "none").await.unwrap().folder_name, None);

    // trash, restore, permanent delete
    v.delete_item(&id, false).await.unwrap();
    assert!(matches!(v.get_item(&id, false), Err(VwError::NotFound(_))));
    assert!(v.get_item(&id, true).is_ok());
    assert!(names(&v, &ItemFilter { trash: true, ..Default::default() }).contains(&"New site 2".to_string()));
    let restored = v.restore_item(&id).await.unwrap();
    assert!(restored.cipher.deleted_date.is_none());
    v.delete_item(&id, true).await.unwrap();
    assert!(mock.cipher(&id).is_none());
    assert!(matches!(v.get_item(&id, true), Err(VwError::NotFound(_))));
}

#[tokio::test]
async fn all_item_types_can_be_created() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;

    let card = v
        .create_item(&ItemInput {
            item_type: Some("card".into()),
            name: Some("Mastercard".into()),
            cardholder_name: Some("Bob".into()),
            number: Some("5500000000000004".into()),
            exp_month: Some("12".into()),
            exp_year: Some("2099".into()),
            code: Some("999".into()),
            brand: Some("Mastercard".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(card.cipher.card.as_ref().unwrap().number.as_deref(), Some("5500000000000004"));
    assert_eq!(v.get_field("Mastercard", "cvv").unwrap(), "999");

    let identity = v
        .create_item(&ItemInput {
            item_type: Some("identity".into()),
            name: Some("Passport".into()),
            identity: Some(vwctl::models::api::CipherIdentity {
                first_name: Some("Bob".into()),
                passport_number: Some("X1234567".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(identity.cipher.identity.as_ref().unwrap().passport_number.as_deref(), Some("X1234567"));
    assert_eq!(v.get_field("Passport", "firstName").unwrap(), "Bob");

    let note = v
        .create_item(&ItemInput {
            item_type: Some("note".into()),
            name: Some("Recovery codes".into()),
            notes: Some("1111-2222".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(note.type_name, "note");
    assert_eq!(v.get_field("Recovery codes", "notes").unwrap(), "1111-2222");

    let ssh = v
        .create_item(&ItemInput {
            item_type: Some("ssh-key".into()),
            name: Some("Prod key".into()),
            private_key: Some("PRIVATE".into()),
            public_key: Some("ssh-ed25519 PUBLIC".into()),
            key_fingerprint: Some("SHA256:xyz".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ssh.cipher.ssh_key.as_ref().unwrap().public_key.as_deref(), Some("ssh-ed25519 PUBLIC"));
    assert_eq!(v.get_field("Prod key", "privateKey").unwrap(), "PRIVATE");
    let raw = mock.all_bodies();
    for secret in ["5500000000000004", "X1234567", "1111-2222", "PRIVATE"] {
        assert!(!raw.contains(secret), "{secret} leaked to the server");
    }
}

#[tokio::test]
async fn item_input_validation() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    let before = mock.cipher_count();

    let bad = |i: ItemInput| async { i };
    let cases = vec![
        ItemInput { name: Some("x".into()), ..Default::default() }, // no type
        ItemInput { item_type: Some("login".into()), ..Default::default() }, // no name
        ItemInput { item_type: Some("spaceship".into()), name: Some("x".into()), ..Default::default() },
        ItemInput { item_type: Some("card".into()), name: Some("x".into()), password: Some("p".into()), ..Default::default() },
        ItemInput { item_type: Some("login".into()), name: Some("x".into()), number: Some("4".into()), ..Default::default() },
        ItemInput { item_type: Some("note".into()), name: Some("x".into()), private_key: Some("k".into()), ..Default::default() },
        ItemInput { item_type: Some("login".into()), name: Some("x".into()), totp: Some("not base32!!".into()), ..Default::default() },
        ItemInput { item_type: Some("login".into()), name: Some("x".into()), collections: Some(vec!["Engineering".into()]), ..Default::default() },
        ItemInput { item_type: Some("login".into()), name: Some("x".into()), organization: Some("Acme Corp".into()), ..Default::default() },
        ItemInput { item_type: Some("login".into()), name: Some("x".into()), folder: Some("missing".into()), ..Default::default() },
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let c = bad(case).await;
        assert!(v.create_item(&c).await.is_err(), "case {i} should fail");
    }
    assert_eq!(mock.cipher_count(), before, "failed creations must not reach the server");

    // type cannot change on edit
    let err = v
        .edit_item("GitHub", &ItemInput { item_type: Some("card".into()), ..Default::default() })
        .await
        .err()
        .unwrap();
    assert!(matches!(err, VwError::Invalid(_)));
    // card fields on a login are rejected on edit too
    assert!(v.edit_item("GitHub", &ItemInput { number: Some("1".into()), ..Default::default() }).await.is_err());
}

#[tokio::test]
async fn organization_items_collections_and_sharing() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;

    // create directly in the organization
    let mut input = login_input("Org credential", "Org-Secret-77!");
    input.organization = Some("Acme Corp".into());
    input.collections = Some(vec!["Engineering".into()]);
    let created = v.create_item(&input).await.unwrap();
    let id = created.cipher.id.clone().unwrap();
    assert_eq!(created.organization_name.as_deref(), Some("Acme Corp"));
    assert_eq!(created.collection_names, ["Engineering"]);
    let raw = mock.cipher(&id).unwrap();
    assert_eq!(raw["organizationId"], ORG_ID);
    // encrypted with the organization key, not the user key
    let name = raw["name"].as_str().unwrap().parse::<EncString>().unwrap();
    assert_eq!(name.decrypt_to_string(&mock.org_key()).unwrap(), "Org credential");
    assert!(name.decrypt_to_string(&mock.user_key()).is_err());

    // org item requires collections
    let mut no_cols = login_input("Org no collection", "x");
    no_cols.organization = Some("Acme Corp".into());
    assert!(v.create_item(&no_cols).await.is_err());

    // new collection, then reassign the item
    let ops = v.create_collection("Acme Corp", "Ops").await.unwrap();
    assert_eq!(ops.name, "Ops");
    let ops_raw = mock.st.lock().unwrap().collections.iter().find(|c| c["id"] == ops.id.as_str()).cloned().unwrap();
    assert_eq!(
        ops_raw["name"].as_str().unwrap().parse::<EncString>().unwrap().decrypt_to_string(&mock.org_key()).unwrap(),
        "Ops"
    );
    let edited = v
        .edit_item(&id, &ItemInput { collections: Some(vec!["Engineering".into(), "Ops".into()]), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(edited.collection_names.len(), 2);
    assert!(v.edit_item("GitHub", &ItemInput { collections: Some(vec!["Ops".into()]), ..Default::default() }).await.is_err());

    // share a personal item (with a per-item key to check re-wrapping is not required here)
    let personal = v.create_item(&login_input("Share me", "Share-Secret-1!")).await.unwrap();
    let pid = personal.cipher.id.clone().unwrap();
    let shared = v.share_item(&pid, "Acme Corp", &["Engineering".to_string()]).await.unwrap();
    assert_eq!(shared.organization_name.as_deref(), Some("Acme Corp"));
    assert_eq!(shared.cipher.login.as_ref().unwrap().password.as_deref(), Some("Share-Secret-1!"));
    let raw = mock.cipher(&pid).unwrap();
    assert_eq!(raw["organizationId"], ORG_ID);
    assert_eq!(
        raw["name"].as_str().unwrap().parse::<EncString>().unwrap().decrypt_to_string(&mock.org_key()).unwrap(),
        "Share me"
    );
    // sharing twice or without collections fails
    assert!(v.share_item(&pid, "Acme Corp", &["Engineering".to_string()]).await.is_err());
    assert!(v.share_item("Wifi", "Acme Corp", &[]).await.is_err());
    assert!(v.share_item("Wifi", "Nope Inc", &["Engineering".to_string()]).await.is_err());

    // collection rename / delete
    v.rename_collection("Acme Corp", "Ops", "Operations").await.unwrap();
    assert!(v.list_collections(Some("Acme Corp")).unwrap().iter().any(|c| c.name == "Operations"));
    v.delete_collection("Acme Corp", "Operations").await.unwrap();
    assert!(!v.list_collections(None).unwrap().iter().any(|c| c.name == "Operations"));
    assert!(v.delete_collection("Acme Corp", "Operations").await.is_err());
}

#[tokio::test]
async fn folders_crud() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    let f = v.create_folder("Ops").await.unwrap();
    assert!(v.list_folders().iter().any(|x| x.name == "Ops"));
    let raw = mock.st.lock().unwrap().folders.iter().find(|x| x["id"] == f.id.as_str()).cloned().unwrap();
    assert!(!raw.to_string().contains("Ops"), "folder names are encrypted");
    let renamed = v.rename_folder("Ops", "Operations").await.unwrap();
    assert_eq!(renamed.name, "Operations");
    assert!(v.list_folders().iter().any(|x| x.name == "Operations"));
    // deleting a folder unfiles its items
    v.move_item("Wifi", "Operations").await.unwrap();
    v.delete_folder("Operations").await.unwrap();
    assert_eq!(v.get_item("Wifi", false).unwrap().folder_name, None);
    assert!(v.create_folder("  ").await.is_err());
    assert!(v.rename_folder("missing", "x").await.is_err());
    assert!(v.delete_folder("missing").await.is_err());
}

#[tokio::test]
async fn organization_members_and_policies() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;

    let members = v.org_members("Acme Corp").await.unwrap();
    assert_eq!(members.len(), 3);
    assert_eq!(members[0]["role"], "owner");
    assert_eq!(members[1]["status"], "accepted");
    assert_eq!(members[2]["status"], "invited");
    assert_eq!(v.org_policies("acme corp").await.unwrap().len(), 1);

    v.invite_member(
        "Acme Corp",
        &["dave@example.com".to_string()],
        "manager",
        false,
        &[MemberCollection { collection: "Engineering".into(), read_only: true, hide_passwords: false }],
    )
    .await
    .unwrap();
    let inv = mock.st.lock().unwrap().invites.last().cloned().unwrap();
    assert_eq!(inv["emails"][0], "dave@example.com");
    assert_eq!(inv["type"], 3);
    assert_eq!(inv["collections"][0]["id"], COLLECTION_ID);
    assert_eq!(inv["collections"][0]["readOnly"], true);
    assert!(v.invite_member("Acme Corp", &[], "user", false, &[]).await.is_err());
    assert!(v.invite_member("Acme Corp", &["x@example.com".to_string()], "wizard", false, &[]).await.is_err());

    v.confirm_member("Acme Corp", "bob@example.com").await.unwrap();
    let conf = mock.st.lock().unwrap().confirmed.last().cloned().unwrap();
    assert_eq!(conf["member"], "member-2");
    assert!(conf["key"].as_str().unwrap().starts_with("4."));
    // a member that has not accepted yet cannot be confirmed
    assert!(v.confirm_member("Acme Corp", "carol@example.com").await.is_err());
    assert!(v.confirm_member("Acme Corp", "ghost@example.com").await.is_err());

    v.reinvite_member("Acme Corp", "carol@example.com").await.unwrap();
    v.remove_member("Acme Corp", "member-2").await.unwrap();
    assert_eq!(mock.st.lock().unwrap().removed_members, ["member-2"]);
}

#[tokio::test]
async fn emergency_access() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let v = login(&mock, dir.path()).await;
    let list = v.emergency_list().await.unwrap();
    assert_eq!(list["trusted"][0]["id"], "ea-1");
    v.emergency_invite("eve@example.com", "takeover", 14).await.unwrap();
    let inv = mock.st.lock().unwrap().invites.last().cloned().unwrap();
    assert_eq!(inv["emergency"]["email"], "eve@example.com");
    assert_eq!(inv["emergency"]["type"], 1);
    assert_eq!(inv["emergency"]["waitTimeDays"], 14);
    assert!(v.emergency_invite("eve@example.com", "bogus", 7).await.is_err());
    v.emergency_initiate("ea-1").await.unwrap();
    v.emergency_approve("ea-1").await.unwrap();
    v.emergency_reject("ea-1").await.unwrap();
    v.emergency_delete("ea-1").await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// sends & attachments
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn text_and_file_sends() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    let settings = mock.settings(dir.path());

    let text = v
        .create_send(&SendInput {
            send_type: Some("text".into()),
            name: Some("Wifi password".into()),
            text: Some("send-body-secret".into()),
            password: Some("send-pw".into()),
            max_access_count: Some(3),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(text.type_name, "text");
    assert_eq!(text.text.as_deref(), Some("send-body-secret"));
    let url = text.url.clone().unwrap();
    assert!(url.contains("/#/send/"), "{url}");
    let bodies = mock.all_bodies();
    assert!(!bodies.contains("send-body-secret") && !bodies.contains("send-pw"), "plaintext leaked");

    assert_eq!(v.list_sends().unwrap().len(), 1);
    assert_eq!(v.get_send("Wifi password").unwrap().max_access_count, Some(3));

    // anyone with the link and the password can read it
    let got = receive_send(&settings, &url, Some("send-pw")).await.unwrap();
    assert_eq!(got.name, "Wifi password");
    assert_eq!(got.text.as_deref(), Some("send-body-secret"));
    assert!(receive_send(&settings, &url, Some("wrong")).await.is_err());
    assert!(receive_send(&settings, &url, None).await.is_err());

    // update and remove password
    let updated = v
        .update_send(&text.id, &SendInput { name: Some("Renamed".into()), notes: Some("note".into()), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(updated.name, "Renamed");
    assert_eq!(updated.notes.as_deref(), Some("note"));
    v.remove_send_password(&text.id).await.unwrap();
    assert!(receive_send(&settings, &url, None).await.is_ok());

    // file send
    let path = dir.path().join("report.txt");
    std::fs::write(&path, b"file send payload").unwrap();
    let file = v
        .create_send(&SendInput {
            send_type: Some("file".into()),
            name: Some("Report".into()),
            file_path: Some(path.to_string_lossy().to_string()),
            delete_in_days: Some(2),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(file.file_name.as_deref(), Some("report.txt"));
    let got = receive_send(&settings, &file.url.clone().unwrap(), None).await.unwrap();
    assert_eq!(got.file_name.as_deref(), Some("report.txt"));
    assert_eq!(got.file_bytes.unwrap(), b"file send payload");
    assert!(!mock.all_bodies().contains("file send payload"));

    // validation
    assert!(v.create_send(&SendInput { send_type: Some("text".into()), name: Some("x".into()), ..Default::default() }).await.is_err());
    assert!(v.create_send(&SendInput { send_type: Some("zip".into()), name: Some("x".into()), ..Default::default() }).await.is_err());
    assert!(v
        .create_send(&SendInput { send_type: Some("text".into()), name: Some("x".into()), text: Some("t".into()), delete_in_days: Some(99), ..Default::default() })
        .await
        .is_err());
    assert!(v.create_send(&SendInput { name: Some("x".into()), ..Default::default() }).await.is_err());

    v.delete_send("Renamed").await.unwrap();
    v.delete_send("Report").await.unwrap();
    assert!(v.list_sends().unwrap().is_empty());
    assert!(v.get_send("Report").is_err());
    assert!(vwctl::vault::sends::parse_send_url("https://example.com/nothing").is_err());
}

#[tokio::test]
async fn attachments_roundtrip() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    let path = dir.path().join("secret.bin");
    let payload: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
    std::fs::write(&path, &payload).unwrap();

    let name = v.add_attachment("GitHub", &path.to_string_lossy(), None).await.unwrap();
    assert_eq!(name, "secret.bin");
    let list = v.list_attachments("GitHub").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].file_name, "secret.bin");

    // the server stores encrypted bytes only
    let id = v.get_item("GitHub", false).unwrap().cipher.id.unwrap();
    let stored = mock.st.lock().unwrap().files.values().next().cloned().unwrap();
    assert_ne!(stored, payload);
    assert_eq!(stored[0], 2);

    let (fname, bytes) = v.download_attachment("GitHub", "secret.bin").await.unwrap();
    assert_eq!(fname, "secret.bin");
    assert_eq!(bytes, payload);
    let (_, by_id) = v.download_attachment(&id, &list[0].id).await.unwrap();
    assert_eq!(by_id, payload);

    // renamed upload + sharing items with attachments is refused
    v.add_attachment("Visa", &path.to_string_lossy(), Some("card-scan.bin")).await.unwrap();
    assert_eq!(v.list_attachments("Visa").unwrap()[0].file_name, "card-scan.bin");
    assert!(v.share_item("Visa", "Acme Corp", &["Engineering".to_string()]).await.is_err());
    assert!(v.download_attachment("GitHub", "missing").await.is_err());

    v.delete_attachment("GitHub", "secret.bin").await.unwrap();
    assert!(v.list_attachments("GitHub").unwrap().is_empty());
    assert!(v.add_attachment("GitHub", "/no/such/file", None).await.is_err());
}

// ---------------------------------------------------------------------------------------------
// export / import / purge / audit
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn export_import_and_purge() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;

    let export = v.export_json(false).unwrap();
    assert_eq!(export["encrypted"], false);
    assert_eq!(export["items"].as_array().unwrap().len(), 6);
    assert_eq!(export["folders"].as_array().unwrap().len(), 2);
    assert!(export.to_string().contains("Gh-Pass-1!"));
    assert!(!export.to_string().contains("Old-Pass-9!"));
    assert_eq!(v.export_json(true).unwrap()["items"].as_array().unwrap().len(), 7);
    assert!(export["items"][0].get("key").is_none());

    let before = mock.cipher_count();
    let n = v.import_json(&export).await.unwrap();
    assert_eq!(n, 6);
    assert_eq!(mock.cipher_count(), before + 6);
    assert_eq!(v.list_folders().len(), 4);
    assert_eq!(names(&v, &ItemFilter { search: Some("GitHub".into()), ..Default::default() }).len(), 2);
    // imported data is encrypted on the wire
    assert!(!mock.all_bodies().contains("4111111111111111"));

    // string types and malformed documents
    let named = serde_json::json!({"items": [{"type": "note", "name": "Imported note", "notes": "n", "secureNote": {"type": 0}}]});
    assert_eq!(v.import_json(&named).await.unwrap(), 1);
    assert!(v.import_json(&serde_json::json!({"encrypted": true, "items": []})).await.is_err());
    assert!(v.import_json(&serde_json::json!({"nope": 1})).await.is_err());
    assert_eq!(v.import_json(&serde_json::json!({"items": []})).await.unwrap(), 0);

    // purge needs the right password
    assert!(v.purge("wrong password").await.is_err());
    v.purge(PASSWORD).await.unwrap();
    assert_eq!(names(&v, &ItemFilter::default()), ["Shared DB"], "organization items survive a personal purge");
}

#[tokio::test]
async fn audit_reports_issues_without_secrets() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let v = login(&mock, dir.path()).await;
    let report = v.audit().unwrap();
    assert_eq!(report.total_items, 6);
    assert_eq!(report.total_logins, 2);
    let weak: Vec<&str> = report.weak_passwords.iter().map(|i| i.name.as_str()).collect();
    assert!(weak.contains(&"GitHub") && weak.contains(&"Shared DB"));
    assert_eq!(report.reused_passwords.len(), 1);
    assert_eq!(report.reused_passwords[0].count, 2);
    assert_eq!(report.missing_totp.len(), 1);
    assert_eq!(report.missing_totp[0].name, "Shared DB");
    assert_eq!(report.insecure_uris.len(), 1);
    assert_eq!(report.expired_cards.len(), 1);
    assert_eq!(report.expired_cards[0].name, "Visa");
    let json = serde_json::to_string(&report).unwrap();
    for secret in ["Gh-Pass-1!", "4111111111111111", "ghp_supersecrettoken"] {
        assert!(!json.contains(secret), "{secret} leaked into the audit report");
    }
}

// ---------------------------------------------------------------------------------------------
// secret injection
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn run_with_secrets_injects_and_scrubs() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let v = login(&mock, dir.path()).await;

    let (program, args) = echo_env("MY_PASSWORD");
    let mut opts = exec(program.clone(), args.clone());
    opts.env = vec![EnvMapping { name: "MY_PASSWORD".into(), item: "GitHub".into(), field: None }];
    let res = v.run_with_secrets(&opts).await.unwrap();
    assert_eq!(res.exit_code, Some(0));
    assert!(res.stdout.contains("[REDACTED]"), "{res:?}");
    assert!(!res.stdout.contains("Gh-Pass-1!"));

    let mut unscrubbed = opts.clone();
    unscrubbed.scrub = false;
    assert!(v.run_with_secrets(&unscrubbed).await.unwrap().stdout.contains("Gh-Pass-1!"));

    // custom field and whole-item injection
    let (p, a) = echo_env("MY_TOKEN");
    let mut o = exec(p, a);
    o.env = vec![EnvMapping { name: "MY_TOKEN".into(), item: "GitHub".into(), field: Some("api token".into()) }];
    o.scrub = false;
    assert!(v.run_with_secrets(&o).await.unwrap().stdout.contains("ghp_supersecrettoken"));
    let (p, a) = echo_env("GITHUB_USERNAME");
    let mut o = exec(p, a);
    o.inject_items = vec!["GitHub".into()];
    assert!(v.run_with_secrets(&o).await.unwrap().stdout.contains("[REDACTED]"), "injected values are scrubbed from output");
    o.scrub = false;
    assert!(v.run_with_secrets(&o).await.unwrap().stdout.contains("alice"));

    // failures
    let mut o = exec(program.clone(), args.clone());
    o.env = vec![EnvMapping { name: "bad name".into(), item: "GitHub".into(), field: None }];
    assert!(v.run_with_secrets(&o).await.is_err());
    o.env = vec![EnvMapping { name: "X".into(), item: "no such item".into(), field: None }];
    assert!(matches!(v.run_with_secrets(&o).await.err().unwrap(), VwError::NotFound(_)));
    assert!(v.run_with_secrets(&exec("definitely-not-a-program-xyz".into(), vec![])).await.is_err());
    assert!(v.run_with_secrets(&exec(String::new(), vec![])).await.is_err());

    // timeout kills long-running processes
    let (p, a) = if cfg!(windows) {
        ("ping".to_string(), vec!["-n".to_string(), "10".into(), "127.0.0.1".into()])
    } else {
        ("sleep".to_string(), vec!["10".to_string()])
    };
    let mut o = exec(p, a);
    o.timeout_secs = Some(1);
    let res = v.run_with_secrets(&o).await.unwrap();
    assert!(res.timed_out);
    assert_eq!(res.exit_code, None);
}

#[tokio::test]
async fn templates_and_env_export() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let v = login(&mock, dir.path()).await;
    let out = v
        .render_template("user={{ vw(\"GitHub\", \"username\") }} pw={{vw('GitHub')}}\nline2")
        .unwrap();
    assert_eq!(out.as_str(), "user=alice pw=Gh-Pass-1!\nline2");
    assert_eq!(v.render_template("no placeholders").unwrap().as_str(), "no placeholders");
    assert!(v.render_template("{{ vw(\"GitHub\" ").is_err());
    assert!(v.render_template("{{ other(\"x\") }}").is_err());
    assert!(matches!(v.render_template("{{ vw(\"ghost\") }}").err().unwrap(), VwError::NotFound(_)));

    let vars = v.env_for_items(&["GitHub".to_string()]).unwrap();
    let get = |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.to_string());
    assert_eq!(get("GITHUB_USERNAME").as_deref(), Some("alice"));
    assert_eq!(get("GITHUB_PASSWORD").as_deref(), Some("Gh-Pass-1!"));
    assert_eq!(get("GITHUB_API_TOKEN").as_deref(), Some("ghp_supersecrettoken"));
    assert_eq!(get("GITHUB_URI").as_deref(), Some("https://github.com/login"));
    assert_eq!(get("GITHUB_TOTP").unwrap().len(), 6);
    let card = v.env_for_items(&["Visa".to_string()]).unwrap();
    assert!(card.iter().any(|(n, v)| n == "VISA_NUMBER" && v.as_str() == "4111111111111111"));
}

// ---------------------------------------------------------------------------------------------
// access policy guardrails
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn read_only_policy_blocks_every_write() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    v.policy = AccessPolicy { read_only: true, ..Default::default() };
    let before = mock.calls().len();

    let is_policy = |e: VwError| matches!(e, VwError::Policy(_));
    assert!(is_policy(v.create_item(&login_input("x", "y")).await.err().unwrap()));
    assert!(is_policy(v.edit_item("GitHub", &ItemInput::default()).await.err().unwrap()));
    assert!(is_policy(v.delete_item("GitHub", false).await.err().unwrap()));
    assert!(is_policy(v.restore_item("Old account").await.err().unwrap()));
    assert!(is_policy(v.move_item("GitHub", "Personal").await.err().unwrap()));
    assert!(is_policy(v.share_item("GitHub", "Acme Corp", &["Engineering".to_string()]).await.err().unwrap()));
    assert!(is_policy(v.create_folder("x").await.err().unwrap()));
    assert!(is_policy(v.rename_folder("Work", "y").await.err().unwrap()));
    assert!(is_policy(v.delete_folder("Work").await.err().unwrap()));
    assert!(is_policy(v.create_collection("Acme Corp", "x").await.err().unwrap()));
    assert!(is_policy(v.invite_member("Acme Corp", &["a@b.c".to_string()], "user", false, &[]).await.err().unwrap()));
    assert!(is_policy(v.remove_member("Acme Corp", "member-2").await.err().unwrap()));
    assert!(is_policy(v.create_send(&SendInput::default()).await.err().unwrap()));
    assert!(is_policy(v.delete_send("x").await.err().unwrap()));
    assert!(is_policy(v.add_attachment("GitHub", "x", None).await.err().unwrap()));
    assert!(is_policy(v.delete_attachment("GitHub", "x").await.err().unwrap()));
    assert!(is_policy(v.import_json(&serde_json::json!({"items": []})).await.err().unwrap()));
    assert!(is_policy(v.purge(PASSWORD).await.err().unwrap()));
    assert!(is_policy(v.emergency_invite("a@b.c", "view", 7).await.err().unwrap()));
    assert_eq!(mock.calls().len(), before, "blocked writes must not hit the network");

    // reads still work
    assert!(v.get_item("GitHub", false).is_ok());
    assert!(v.audit().is_ok());
}

#[tokio::test]
async fn mask_secrets_policy_hides_secret_values() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    v.policy = AccessPolicy { mask_secrets: true, ..Default::default() };

    let gh = v.get_item("GitHub", false).unwrap();
    let l = gh.cipher.login.as_ref().unwrap();
    assert_eq!(l.password.as_deref(), Some("********"));
    assert_eq!(l.totp.as_deref(), Some("********"));
    assert_eq!(l.username.as_deref(), Some("alice"), "non-secret values stay visible");
    assert_eq!(gh.cipher.fields[0].value.as_deref(), Some("********"));
    let visa = v.get_item("Visa", false).unwrap().cipher.card.unwrap();
    assert_eq!(visa.number.as_deref(), Some("********"));
    assert_eq!(visa.code.as_deref(), Some("********"));
    assert_eq!(visa.cardholder_name.as_deref(), Some("Alice A"));
    assert_eq!(v.get_item("Me", false).unwrap().cipher.identity.unwrap().ssn.as_deref(), Some("********"));
    assert_eq!(v.get_item("Deploy key", false).unwrap().cipher.ssh_key.unwrap().private_key.as_deref(), Some("********"));
    assert_eq!(v.get_item("Wifi", false).unwrap().cipher.notes.as_deref(), Some("********"));
    let json = serde_json::to_string(&v.get_item("GitHub", false).unwrap()).unwrap();
    assert!(!json.contains("Gh-Pass-1!") && !json.contains("ghp_supersecrettoken"));

    assert_eq!(v.get_field("GitHub", "password").unwrap(), "********");
    assert_eq!(v.get_field("GitHub", "username").unwrap(), "alice");
    assert!(matches!(v.get_totp("GitHub"), Err(VwError::Policy(_))));
    assert!(matches!(v.export_json(false), Err(VwError::Policy(_))));
    assert!(matches!(v.render_template("{{ vw(\"GitHub\") }}"), Err(VwError::Policy(_))));
    assert!(matches!(v.env_for_items(&["GitHub".to_string()]), Err(VwError::Policy(_))));
    assert!(matches!(v.download_attachment("GitHub", "x").await, Err(VwError::Policy(_))));
    // masked sends
    let mut w = login(&mock, dir.path()).await;
    w.create_send(&SendInput { send_type: Some("text".into()), name: Some("s".into()), text: Some("body".into()), ..Default::default() }).await.unwrap();
    w.policy = AccessPolicy { mask_secrets: true, ..Default::default() };
    let s = w.get_send("s").unwrap();
    assert_eq!(s.text.as_deref(), Some("********"));
    assert!(s.url.is_none());

    // injecting secrets into a process keeps working: the model never sees the values
    let (p, a) = echo_env("PW");
    let mut o = exec(p, a);
    o.env = vec![EnvMapping { name: "PW".into(), item: "GitHub".into(), field: None }];
    let res = v.run_with_secrets(&o).await.unwrap();
    assert!(res.stdout.contains("[REDACTED]"));
}

#[tokio::test]
async fn folder_scope_policy_limits_visibility() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    v.policy = AccessPolicy { allow_folders: vec!["Work".into()], ..Default::default() };

    assert_eq!(names(&v, &ItemFilter::default()), ["GitHub"]);
    assert!(matches!(v.get_item("Wifi", false), Err(VwError::NotFound(_))));
    assert!(matches!(v.get_field("Visa", "number"), Err(VwError::NotFound(_))));
    assert_eq!(v.list_folders().len(), 1);
    assert_eq!(v.audit().unwrap().total_items, 1);
    // cannot write outside the allowed scope
    assert!(matches!(v.create_item(&login_input("outside", "x")).await, Err(VwError::Policy(_))));
    let mut inside = login_input("inside", "pw-inside-1");
    inside.folder = Some("Work".into());
    assert!(v.create_item(&inside).await.is_ok());
    assert!(matches!(v.move_item("GitHub", "Personal").await, Err(VwError::Policy(_))));
    assert!(matches!(v.create_folder("another").await, Err(VwError::Policy(_))));
    assert!(matches!(v.delete_folder("Personal").await, Err(VwError::Policy(_))));
    assert!(matches!(v.org_members("Acme Corp").await, Err(VwError::Policy(_))));
    assert!(matches!(v.import_json(&serde_json::json!({"items": []})).await, Err(VwError::Policy(_))));
    // exec cannot reach hidden items
    let (p, a) = echo_env("X");
    let mut o = exec(p, a);
    o.env = vec![EnvMapping { name: "X".into(), item: "Visa".into(), field: Some("number".into()) }];
    assert!(matches!(v.run_with_secrets(&o).await, Err(VwError::NotFound(_))));
}

#[tokio::test]
async fn organization_scope_policy_limits_visibility() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    v.policy = AccessPolicy { allow_orgs: vec!["Acme Corp".into()], ..Default::default() };
    assert_eq!(names(&v, &ItemFilter::default()), ["Shared DB"]);
    assert_eq!(v.list_orgs().len(), 1);
    assert!(v.org_members("Acme Corp").await.is_ok());
    assert!(v.get_item("GitHub", false).is_err());
    v.policy = AccessPolicy { allow_orgs: vec!["Another Org".into()], ..Default::default() };
    assert!(names(&v, &ItemFilter::default()).is_empty());
    assert!(matches!(v.org_members("Acme Corp").await, Err(VwError::Policy(_))));
}

#[tokio::test]
async fn disable_exec_policy_and_audit_log() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v = login(&mock, dir.path()).await;
    let log = dir.path().join("audit.jsonl");
    v.policy = AccessPolicy {
        disable_exec: true,
        read_only: true,
        mask_secrets: true,
        audit_log: Some(log.clone()),
        ..Default::default()
    };
    let (p, a) = echo_env("X");
    assert!(matches!(v.run_with_secrets(&exec(p, a)).await, Err(VwError::Policy(_))));
    let _ = v.get_item("GitHub", false).unwrap();
    let _ = v.get_field("GitHub", "password").unwrap();
    assert!(v.create_item(&login_input("x", "super-secret-pw")).await.is_err());

    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(lines.len() >= 4, "{text}");
    assert!(lines.iter().any(|l| l["action"] == "run_with_secrets" && l["allowed"] == false));
    assert!(lines.iter().any(|l| l["action"] == "item_get" && l["allowed"] == true));
    assert!(lines.iter().any(|l| l["action"] == "item_create" && l["allowed"] == false));
    assert!(lines.iter().all(|l| l["timestamp"].is_string()));
    for secret in ["Gh-Pass-1!", "super-secret-pw"] {
        assert!(!text.contains(secret), "audit log must never contain secrets");
    }
}

// ---------------------------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------------------------

#[test]
fn cli_definition_is_valid() {
    vwctl::cli::Cli::command().debug_assert();
    use clap::Parser;
    let parse = |args: &[&str]| vwctl::cli::Cli::try_parse_from(std::iter::once("vwctl").chain(args.iter().copied()));
    assert!(parse(&["item", "list", "--search", "git", "--full"]).is_ok());
    assert!(parse(&["item", "create", "My login", "--username", "bob", "--generate-password", "--uri", "https://a.b"]).is_ok());
    assert!(parse(&["item", "create", "Card", "--type", "card", "--number", "4111", "--hidden-field", "pin=1"]).is_ok());
    assert!(parse(&["item", "share", "x", "--org", "Acme", "--collection", "Eng"]).is_ok());
    assert!(parse(&["org", "invite", "Acme", "a@b.c", "--role", "admin", "--collection", "Eng:ro:hide"]).is_ok());
    assert!(parse(&["run", "-e", "DB=prod/password", "-i", "api", "--", "echo", "hi"]).is_ok());
    assert!(parse(&["send", "create", "--type", "file", "--name", "x", "--file", "a.txt"]).is_ok());
    assert!(parse(&["attachment", "upload", "item", "file.bin"]).is_ok());
    assert!(parse(&["mcp", "--read-only", "--mask-secrets", "--allow-folder", "AI", "--allow-folder", "Ops", "--disable-exec"]).is_ok());
    assert!(parse(&["generate", "passphrase", "--words", "6", "--capitalize"]).is_ok());
    assert!(parse(&["item", "share", "x", "--org", "Acme"]).is_err(), "collection is required");
    assert!(parse(&["run", "--env", "A=b"]).is_err(), "command is required");
    assert!(parse(&["bogus"]).is_err());
}
