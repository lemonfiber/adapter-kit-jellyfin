use std::path::PathBuf;

use lemonfiber_contract::adapter::UPSTREAM_FILE;

use super::{Credential, Holding, Upstream};

fn directory(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "adapter-kit-jellyfin-credential-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn a_password() -> String {
    ('d'..='q').collect()
}

#[test]
fn the_file_lemonfiber_wrote_is_read_as_the_credential() {
    let dir = directory("read");
    let password = a_password();
    let _ = std::fs::write(
        dir.join(UPSTREAM_FILE),
        format!(r#"{{"username":"admin","password":"{password}"}}"#),
    );
    assert_eq!(
        Upstream::in_directory(&dir).credential(),
        Ok(Credential {
            username: "admin".to_owned(),
            password,
        })
    );
}

#[test]
fn a_missing_file_is_refused_by_name() {
    let dir = directory("missing");
    let refused = Upstream::in_directory(&dir).credential();
    assert!(
        refused
            .as_ref()
            .is_err_and(|why| why.starts_with("upstream.json could not be read")),
        "{refused:?}"
    );
}

#[test]
fn a_file_that_is_not_an_object_of_strings_is_refused_without_quoting_it() {
    let dir = directory("unreadable");
    let password = a_password();
    for written in [
        format!("password={password}"),
        format!(r#"{{"username":"admin","password":["{password}"]}}"#),
    ] {
        let _ = std::fs::write(dir.join(UPSTREAM_FILE), written);
        let refused = Upstream::in_directory(&dir).credential();
        assert_eq!(
            refused,
            Err("upstream.json is not an object of named strings")
        );
    }
}

#[test]
fn a_part_that_is_missing_and_an_empty_name_are_no_credential_and_are_named() {
    let dir = directory("missing-part");
    for (written, missing) in [
        (r#"{"username":"admin"}"#, "upstream.json names no password"),
        (r#"{"password":""}"#, "upstream.json names no username"),
        (
            r#"{"username":"","password":"x"}"#,
            "upstream.json names no username",
        ),
    ] {
        let _ = std::fs::write(dir.join(UPSTREAM_FILE), written);
        assert_eq!(Upstream::in_directory(&dir).credential(), Err(missing));
    }
}

#[test]
fn a_password_written_down_as_empty_is_the_password_of_an_account_without_one() {
    let dir = directory("empty-password");
    let _ = std::fs::write(
        dir.join(UPSTREAM_FILE),
        r#"{"username":"admin","password":""}"#,
    );
    assert_eq!(
        Upstream::in_directory(&dir).credential(),
        Ok(Credential {
            username: "admin".to_owned(),
            password: String::new(),
        })
    );
}

#[test]
fn a_credential_never_prints_its_password() {
    let password = a_password();
    let held = Credential {
        username: "admin".to_owned(),
        password: password.clone(),
    };
    assert!(!format!("{held:?}").contains(&password));
}

#[test]
fn a_file_that_cannot_be_read_is_refused_by_name() {
    let dir = directory("directory");
    let _ = std::fs::create_dir_all(dir.join(UPSTREAM_FILE));
    let refused = Upstream::in_directory(&dir).credential();
    assert!(
        refused
            .as_ref()
            .is_err_and(|why| why.starts_with("upstream.json could not be")),
        "{refused:?}"
    );
}

#[test]
fn the_server_a_credential_is_for_is_read_where_lemonfiber_names_one() {
    let dir = directory("server");
    let read = |written: &str| {
        let _ = std::fs::write(dir.join(UPSTREAM_FILE), written);
        Upstream::in_directory(&dir).server()
    };

    assert_eq!(read(r#"{"username":"admin","password":""}"#), Ok(None));
    assert_eq!(read(r#"{"server":""}"#), Ok(None));
    assert_eq!(read(r#"{"server":"4815"}"#), Ok(Some("4815".to_owned())));
    assert!(read("[]").is_err());
    assert_eq!(administrator_names_no_server(), Ok(None));
}

fn administrator_names_no_server() -> Result<Option<String>, &'static str> {
    Credential {
        username: "admin".to_owned(),
        password: a_password(),
    }
    .server()
}
