use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::*;

const ABSENT: StoreError = StoreError::Absent("no Secret Service session");
const REFUSED: StoreError = StoreError::Refused("access denied, locked or failed");

/// A key store in memory; `down` makes it answer like a system without
/// one, or like one that refuses.
#[derive(Clone, Default)]
struct Memory {
    held: Arc<Mutex<BTreeMap<String, String>>>,
    down: Option<StoreError>,
}

impl Memory {
    fn down(error: StoreError) -> Self {
        Self {
            down: Some(error),
            ..Self::default()
        }
    }

    fn up(&self) -> Result<(), StoreError> {
        match self.down {
            Some(StoreError::Absent(reason)) => Err(StoreError::Absent(reason)),
            _ => Ok(()),
        }
    }

    fn answer(&self) -> Result<(), StoreError> {
        self.down.map_or(Ok(()), Err)
    }
}

impl Store for Memory {
    fn state(&self) -> Result<(), StoreError> {
        self.up()
    }

    fn get(&self, name: &str) -> Result<Option<String>, StoreError> {
        self.answer()?;
        Ok(self.held.lock().unwrap().get(name).cloned())
    }

    fn set(&self, name: &str, value: &str) -> Result<(), StoreError> {
        self.answer()?;
        self.held
            .lock()
            .unwrap()
            .insert(name.to_string(), value.to_string());
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<bool, StoreError> {
        self.answer()?;
        Ok(self.held.lock().unwrap().remove(name).is_some())
    }
}

fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/secrets-test")
        .join(std::process::id().to_string())
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn secrets(store: &Memory, credentials: Option<PathBuf>, env: &[(&str, &str)]) -> Secrets {
    let env: BTreeMap<String, String> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Secrets::new(
        Box::new(store.clone()),
        credentials,
        Box::new(move |name| env.get(name).cloned()),
    )
}

const TOKEN: &str = "URDR_SOURCE_QA_TOKEN";

#[test]
fn the_store_wins_and_the_places_below_it_are_shadowed() {
    let store = Memory::default();
    store.set(TOKEN, "from-store").unwrap();
    let systemd = dir("systemd");
    std::fs::write(systemd.join(TOKEN), "from-systemd\n").unwrap();
    let found = secrets(&store, Some(systemd), &[(TOKEN, "from-env")]).find(TOKEN);
    assert_eq!(found.value.as_deref(), Some("from-store"));
    assert_eq!(found.from, Some(Place::Store));
    assert_eq!(found.shadowed, [Place::Systemd, Place::Environment]);
}

#[test]
fn an_absent_or_refusing_store_is_skipped_and_an_empty_value_is_no_value() {
    for (error, state) in [(ABSENT, Err(ABSENT)), (REFUSED, Ok(()))] {
        let all = secrets(&Memory::down(error), None, &[(TOKEN, "from-env")]);
        assert_eq!(all.store_state(), state);
        let found = all.find(TOKEN);
        assert_eq!(found.value.as_deref(), Some("from-env"));
        assert_eq!(found.from, Some(Place::Environment));
    }
    // Empty, it is no value, but where it was set empty is kept.
    let empty = secrets(&Memory::default(), None, &[(TOKEN, "")]).find(TOKEN);
    assert_eq!(
        empty,
        Found {
            empty: Some(Place::Environment),
            ..Found::default()
        }
    );
    assert_eq!(empty.for_source().as_deref(), Some(""));
    assert_eq!(
        secrets(&Memory::default(), None, &[])
            .find(TOKEN)
            .for_source(),
        None
    );
    // A value anywhere wins over an empty one above it.
    let store = Memory::default();
    store.set(TOKEN, "").unwrap();
    let below = secrets(&store, None, &[(TOKEN, "from-env")]).find(TOKEN);
    assert_eq!(below.value.as_deref(), Some("from-env"));
    assert_eq!(below.from, Some(Place::Environment));
    assert_eq!(below.empty, None);
}

#[test]
fn a_master_is_made_once_in_the_store_and_found_again() {
    let store = Memory::default();
    let config = dir("master-store");
    let all = secrets(&store, None, &[]);
    let (first, from) = all.master(&config).unwrap();
    assert_eq!(from, MasterSource::Store);
    assert_eq!(all.master(&config).unwrap(), (first, MasterSource::Store));
    assert!(!config.join(MASTER_FILE).exists());
    // The directory exists anyway, for a sandbox entry to take effect.
    assert!(config.join(SECRET_DIR).is_dir());
}

#[test]
fn without_a_store_the_master_is_a_private_file_checked_on_reading() {
    let store = Memory::down(ABSENT);
    let config = dir("master-file");
    let all = secrets(&store, None, &[]);
    let (first, from) = all.master(&config).unwrap();
    assert_eq!(from, MasterSource::File { created: true });
    assert_eq!(
        all.master(&config).unwrap(),
        (first, MasterSource::File { created: false })
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = config.join(MASTER_FILE);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir = std::fs::metadata(config.join(SECRET_DIR)).unwrap();
        assert_eq!(dir.permissions().mode() & 0o777, 0o700);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(all.master(&config), Err(MasterError::Permissions(path)));
    }
}

#[test]
fn a_refusing_store_keeps_a_new_master_from_being_made() {
    let config = dir("master-refused");
    let all = secrets(&Memory::down(REFUSED), None, &[]);
    assert_eq!(
        all.master(&config),
        Err(MasterError::StoreRefused("access denied, locked or failed"))
    );
    assert_eq!(
        all.master_place(&config),
        Err(MasterError::StoreRefused("access denied, locked or failed"))
    );
    assert!(!config.join(MASTER_FILE).exists());
    // A master the file already holds is still the one.
    let first = secrets(&Memory::down(ABSENT), None, &[])
        .master(&config)
        .unwrap()
        .0;
    assert_eq!(
        all.master(&config).unwrap(),
        (first, MasterSource::File { created: false })
    );
}

#[test]
fn a_systemd_credential_gives_the_master() {
    let store = Memory::down(ABSENT);
    let systemd = dir("master-systemd");
    std::fs::write(systemd.join(MASTER), format!("{}\n", "ab".repeat(32))).unwrap();
    let (master, from) = secrets(&store, Some(systemd), &[])
        .master(&dir("master-systemd-config"))
        .unwrap();
    assert_eq!(from, MasterSource::Systemd);
    assert_eq!(master, [0xab; 32]);
}

#[test]
fn processes_starting_together_agree_on_one_master() {
    let store = Memory::down(ABSENT);
    // Many rounds: a reader that comes between making the file and filling
    // it shows up only now and then.
    for round in 0..200 {
        let config = dir(&format!("master-race-{round}"));
        let masters: Vec<[u8; 32]> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8)
                .map(|_| {
                    let config = config.clone();
                    let store = store.clone();
                    scope.spawn(move || secrets(&store, None, &[]).master(&config).unwrap().0)
                })
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        assert!(masters.windows(2).all(|pair| pair[0] == pair[1]));
    }
}

/// Sources `qa` and `dev` on one set of credentials `team`, a source named
/// `team` on its own secrets, and `old`, which takes a token of its own.
fn shared() -> Catalog {
    let http = |extra: &str| {
        format!(
            "type = \"http\"\nurl = \"https://logs.example\"\nquery = \"lucene\"\nmap = \".hits[]\"\n\
             request = {{ path = \"/search\", params = {{ q = \"{{query}}\" }} }}\n{extra}"
        )
    };
    let sources = format!(
        "[source.qa]\n{}\n[source.dev]\n{}\n[source.team]\n{}\n[source.old]\n{}",
        http("auth = { kind = \"basic\" }\ncredentials = \"team\""),
        http("auth = { kind = \"bearer\" }\ncredentials = \"team\""),
        http("auth = { kind = \"basic\" }"),
        http("auth = { kind = \"bearer\" }"),
    );
    Catalog::from_texts("", &sources, &[]).unwrap()
}

#[test]
fn a_source_on_a_set_addresses_the_set_and_own_its_old_name() {
    let catalog = shared();
    let qa = set_target(&catalog, Address::Source("qa"), "user").unwrap();
    assert_eq!(qa.name.as_str(), "URDR_CREDENTIALS_TEAM_USER");
    assert_eq!(qa.users, ["dev", "qa"]);
    assert_eq!(
        qa.shared().as_deref(),
        Some("credentials team, used by dev, qa")
    );
    // The set by name: what any of its sources takes.
    let token = set_target(&catalog, Address::Credentials("team"), "token").unwrap();
    assert_eq!(token.name.as_str(), "URDR_CREDENTIALS_TEAM_TOKEN");
    // A source named like the set keeps its own secrets.
    let team = set_target(&catalog, Address::Source("team"), "user").unwrap();
    assert_eq!(team.name.as_str(), "URDR_SOURCE_TEAM_USER");
    assert_eq!(team.shared(), None);
    // What qa read before it moved to the set.
    let own = remove_target(&catalog, Address::Own("qa"), "user");
    assert_eq!(own.name.as_str(), "URDR_SOURCE_QA_USER");
    // A source no longer configured still has a name to remove.
    let gone = remove_target(&catalog, Address::Source("gone"), "token");
    assert_eq!(gone.name.as_str(), "URDR_SOURCE_GONE_TOKEN");
}

#[test]
fn a_key_read_under_another_name_is_not_removed() {
    let http = "type = \"http\"\nurl = \"https://logs.example\"\nquery = \"lucene\"\nmap = \".hits[]\"\n\
                request = { path = \"/search\", params = { q = \"{query}\" } }\n";
    let sources = format!(
        "[source.qa]\n{http}auth = {{ kind = \"basic\" }}\ncredentials = \"team-logs\"\n\
         [source.team-qa]\n{http}auth = {{ kind = \"bearer\" }}\n"
    );
    let catalog = Catalog::from_texts("", &sources, &[]).unwrap();
    assert_eq!(
        removable(&catalog, Address::Credentials("team_logs"), "user").unwrap_err(),
        "URDR_CREDENTIALS_TEAM_LOGS_USER is read by credentials team-logs, not by credentials team_logs; remove it by that name"
    );
    assert_eq!(
        removable(&catalog, Address::Own("team_qa"), "token").unwrap_err(),
        "URDR_SOURCE_TEAM_QA_TOKEN is read by source team-qa, not by source team_qa; remove it by that name"
    );
    // By its own name, and keys no one reads, go.
    assert!(removable(&catalog, Address::Credentials("team-logs"), "user").is_ok());
    assert!(removable(&catalog, Address::Own("team-qa"), "token").is_ok());
    assert!(removable(&catalog, Address::Own("qa"), "user").is_ok());
    assert!(removable(&catalog, Address::Own("team_qa"), "user").is_ok());
    assert!(removable(&catalog, Address::Credentials("gone"), "user").is_ok());
}

#[test]
fn a_set_takes_what_its_sources_take_and_must_be_named_by_one() {
    let catalog = shared();
    assert_eq!(
        set_target(&catalog, Address::Credentials("nope"), "token").unwrap_err(),
        "no source names credentials nope; sets: team"
    );
    assert_eq!(
        set_target(&catalog, Address::Source("old"), "user").unwrap_err(),
        "source old takes no user; it takes: token"
    );
    assert!(set_target(&catalog, Address::Credentials("team"), "password").is_ok());
}

#[test]
fn the_list_shows_a_secret_of_a_set_once_with_its_sources() {
    let catalog = shared();
    let store = Memory::default();
    store.set("URDR_CREDENTIALS_TEAM_USER", "u").unwrap();
    let list = list(&catalog, &secrets(&store, None, &[]), &dir("list-shared"));
    let lines: Vec<&str> = list.lines().collect();
    let team: Vec<&&str> = lines
        .iter()
        .filter(|l| l.contains("URDR_CREDENTIALS_TEAM_"))
        .collect();
    assert_eq!(team.len(), 3, "{list}");
    assert!(
        team.iter()
            .all(|l| l.starts_with("team (credentials: dev, qa)")),
        "{list}"
    );
    assert!(
        team.iter()
            .any(|l| l.contains("URDR_CREDENTIALS_TEAM_USER") && l.ends_with("key store")),
        "{list}"
    );
    assert!(list.contains("URDR_SOURCE_TEAM_USER"), "{list}");
    assert!(
        !list.contains("PLANTED") && !list.contains(" u\n"),
        "{list}"
    );
}

#[test]
fn the_list_marks_an_empty_password_of_basic_auth_and_no_other_empty_secret() {
    let env = [
        ("URDR_SOURCE_TEAM_USER", ""),
        ("URDR_SOURCE_TEAM_PASSWORD", ""),
        ("URDR_SOURCE_OLD_TOKEN", ""),
    ];
    let list = list(
        &shared(),
        &secrets(&Memory::default(), None, &env),
        &dir("list-empty"),
    );
    let from = |name: &str| -> String {
        let line = list.lines().find(|l| l.contains(name)).unwrap();
        line.split(name).nth(1).unwrap().trim().to_string()
    };
    assert_eq!(from("URDR_SOURCE_TEAM_PASSWORD"), "environment (empty)");
    assert_eq!(from("URDR_SOURCE_TEAM_USER"), "missing");
    assert_eq!(from("URDR_SOURCE_OLD_TOKEN"), "missing");
}
