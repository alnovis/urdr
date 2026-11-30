use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::*;

/// A key store in memory; `down` makes it answer like a system without one.
#[derive(Clone, Default)]
struct Memory {
    held: Arc<Mutex<BTreeMap<String, String>>>,
    down: bool,
}

impl Store for Memory {
    fn get(&self, name: &str) -> Result<Option<String>, Unavailable> {
        if self.down {
            return Err(Unavailable("no Secret Service session"));
        }
        Ok(self.held.lock().unwrap().get(name).cloned())
    }

    fn set(&self, name: &str, value: &str) -> Result<(), Unavailable> {
        if self.down {
            return Err(Unavailable("no Secret Service session"));
        }
        self.held
            .lock()
            .unwrap()
            .insert(name.to_string(), value.to_string());
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<bool, Unavailable> {
        if self.down {
            return Err(Unavailable("no Secret Service session"));
        }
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
fn an_unavailable_store_is_skipped_and_an_empty_value_is_none() {
    let store = Memory {
        down: true,
        ..Memory::default()
    };
    let all = secrets(&store, None, &[(TOKEN, "from-env")]);
    assert_eq!(
        all.store_state(),
        Err(Unavailable("no Secret Service session"))
    );
    let found = all.find(TOKEN);
    assert_eq!(found.value.as_deref(), Some("from-env"));
    assert_eq!(found.from, Some(Place::Environment));
    let empty = secrets(&Memory::default(), None, &[(TOKEN, "")]).find(TOKEN);
    assert_eq!(empty, Found::default());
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
}

#[test]
fn without_a_store_the_master_is_a_private_file_checked_on_reading() {
    let store = Memory {
        down: true,
        ..Memory::default()
    };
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
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(all.master(&config), Err(MasterError::Permissions(path)));
    }
}

#[test]
fn a_systemd_credential_gives_the_master() {
    let store = Memory {
        down: true,
        ..Memory::default()
    };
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
    let store = Memory {
        down: true,
        ..Memory::default()
    };
    let config = dir("master-race");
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
