use crate::check_error;
use anyhow::{anyhow, bail, ensure, Context, Result};
use berth_common::{validate_hub_public_url, IdentityView, TokenKind};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliConfig {
    pub url: String,
    pub token: String,
}

impl CliConfig {
    pub async fn identity(&self, http: &Client) -> Result<IdentityView> {
        Ok(check_error(
            http.get(format!("{}/api/v1/me", self.url))
                .bearer_auth(&self.token)
                .timeout(Duration::from_secs(30))
                .send()
                .await?,
        )
        .await?
        .json()
        .await?)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    harness: String,
    key_id: Uuid,
    config: CliConfig,
}

/// A single portable file component, including on case-insensitive Windows filesystems.
#[derive(Clone)]
pub(crate) struct Harness(String);

impl std::str::FromStr for Harness {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if !(1..=63).contains(&name.len())
            || name.starts_with('-')
            || name.ends_with('-')
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || matches!(name, "con" | "prn" | "aux" | "nul")
            || (name.len() == 4
                && (name.starts_with("com") || name.starts_with("lpt"))
                && name.as_bytes()[3].is_ascii_digit())
        {
            return Err("Use 1–63 lowercase ASCII letters, digits or internal hyphens, excluding reserved filenames.");
        }
        Ok(Self(name.to_owned()))
    }
}

impl Harness {
    pub fn directory() -> Result<PathBuf> {
        let home = dirs::home_dir().context("Cannot determine user home directory")?;
        Ok(home.join(".config").join("berth").join("harnesses"))
    }

    fn path(&self, dir: &Path) -> Result<PathBuf> {
        if dir.is_symlink() {
            bail!("Refusing to use a symlinked Harness directory.");
        }
        Ok(dir.join(format!("{}.toml", self.0)))
    }

    fn read(&self, dir: &Path) -> Result<Option<Credential>> {
        let path = self.path(dir)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            meta.is_file() && meta.len() <= 4096,
            "Invalid Harness credential file."
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o077 == 0,
                "Harness credential must be private (0600)."
            );
        }
        // TOML diagnostics include the source line, which may contain the bearer token.
        let mut stored: Credential = toml::from_str(&fs::read_to_string(path)?).map_err(|_| {
            anyhow!("Invalid Harness credential file. Disconnect and reconnect this Harness.")
        })?;
        ensure!(
            stored.harness == self.0,
            "Harness credential does not match its file."
        );
        stored.config.url = validate_hub_public_url(&stored.config.url)
            .map_err(|_| anyhow!("Invalid saved Hub origin."))?;
        TokenKind::Harness.validate(&stored.config.token)?;
        Ok(Some(stored))
    }

    pub fn load(&self, dir: &Path) -> Result<CliConfig> {
        self.read(dir)?.map(|c| c.config).with_context(|| {
            format!(
                "Missing Berth credentials for '{}'. Use Hub Console → Harness → Connect.",
                self.0
            )
        })
    }

    pub async fn connect(&self, dir: &Path, http: &Client, url: &str, key_id: Uuid) -> Result<()> {
        let url = validate_hub_public_url(url)?;
        let token =
            rpassword::prompt_password(format!("Paste Berth key for '{}' at {url}: ", self.0))?;
        let config = CliConfig {
            url,
            token: token.trim().to_owned(),
        };
        TokenKind::Harness.validate(&config.token)?;
        let identity = config.identity(http).await?;
        ensure!(
            identity.principal_type == "agent"
                && identity.agent_key_id.as_deref() == Some(key_id.to_string().as_str()),
            "This key does not match the selected Harness key."
        );
        self.save(dir, config, key_id)?;
        println!("Connected Harness '{}'.", self.0);
        Ok(())
    }

    // Serialize the read/check/replace sequence with disconnect, including across CLI processes.
    fn lock(dir: &Path) -> Result<fs::File> {
        let path = dir.join(".lock");
        if path.is_symlink() {
            bail!("Invalid Harness lock file.");
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        file.lock()?;
        Ok(file)
    }

    // Called under the directory lock. A Hub can have several URLs and rotating
    // the secret preserves its public key ID. Neither URL nor token identifies a binding.
    fn ensure_key_available(&self, dir: &Path, key_id: Uuid) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let filename = entry?.file_name();
            let Some(name) = filename.to_str().and_then(|s| s.strip_suffix(".toml")) else {
                continue;
            };
            let Ok(other) = name.parse::<Harness>() else {
                continue;
            };
            if name == self.0 {
                continue;
            }
            let peer = other.read(dir).with_context(|| {
                format!("Cannot verify the local binding for '{name}'. Check its credential file.")
            })?;
            ensure!(
                peer.is_none_or(|p| p.key_id != key_id),
                "This key is already connected as '{name}'. Create a separate key for '{}', or disconnect '{name}' first to rename it.",
                self.0
            );
        }
        Ok(())
    }

    fn save(&self, dir: &Path, config: CliConfig, key_id: Uuid) -> Result<()> {
        let path = self.path(dir)?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
        let _guard = Self::lock(dir)?;
        let existing = self.read(dir)?;
        if let Some(ref saved) = existing {
            ensure!(
                saved.config.url == config.url && saved.key_id == key_id,
                "Harness '{}' is already bound to another key. Choose a different name or disconnect it first.",
                self.0
            );
        }
        self.ensure_key_available(dir, key_id)?;
        let stored = Credential {
            harness: self.0.clone(),
            key_id,
            config,
        };
        let mut temp = NamedTempFile::new_in(dir)?;
        temp.write_all(toml::to_string(&stored)?.as_bytes())?;
        temp.as_file().sync_all()?;
        if existing.is_some() {
            temp.persist(path)?;
        } else {
            temp.persist_noclobber(path)?;
        }
        Ok(())
    }

    pub fn disconnect(&self, dir: &Path) -> Result<()> {
        let path = self.path(dir)?;
        if !dir.try_exists()? {
            println!("Harness '{}' is not connected.", self.0);
            return Ok(());
        }
        let _guard = Self::lock(dir)?;
        match fs::remove_file(path) {
            Ok(()) => println!("Removed local credentials for '{}'.", self.0),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                println!("Harness '{}' is not connected.", self.0)
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(c: char) -> CliConfig {
        CliConfig {
            url: "https://hub.example.com".into(),
            token: format!("bt_{}", c.to_string().repeat(43)),
        }
    }

    #[test]
    fn harness_names_are_portable_and_unambiguous() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a:b",
            "A",
            "-x",
            "x-",
            "con",
            "lpt1",
            "com0",
            "a ",
            "a\n",
            &"a".repeat(64),
        ] {
            assert!(name.parse::<Harness>().is_err(), "{name:?}");
        }
        for name in ["a", "codex", "claude-code", "ci-1", &"x".repeat(63)] {
            assert!(name.parse::<Harness>().is_ok());
        }
    }

    #[test]
    fn isolated_rotation_and_disconnect_leave_neighbors_and_binary_intact() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("harnesses");
        let binary = root.path().join("bin/berth");
        fs::create_dir(binary.parent().unwrap()).unwrap();
        fs::write(&binary, "shared").unwrap();
        let a: Harness = "codex".parse().unwrap();
        let b: Harness = "cursor".parse().unwrap();
        let id = Uuid::new_v4();
        a.save(&dir, config('a'), id).unwrap();
        assert!(b.load(&dir).is_err());
        b.save(&dir, config('b'), Uuid::new_v4()).unwrap();
        assert!(a.save(&dir, config('x'), Uuid::new_v4()).is_err());
        assert_eq!(a.load(&dir).unwrap().token, config('a').token);
        a.save(&dir, config('c'), id).unwrap();
        assert_eq!(a.load(&dir).unwrap().token, config('c').token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(a.path(&dir).unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        a.disconnect(&dir).unwrap();
        a.disconnect(&dir).unwrap();
        assert!(a.load(&dir).is_err());
        assert_eq!(b.load(&dir).unwrap().token, config('b').token);
        assert_eq!(fs::read_to_string(binary).unwrap(), "shared");
    }

    #[test]
    fn one_key_cannot_be_shared_across_local_names_or_hub_aliases() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let first: Harness = "codex".parse().unwrap();
        let other: Harness = "cursor".parse().unwrap();
        let key_id = Uuid::new_v4();
        first.save(dir, config('a'), key_id).unwrap();
        let mut rotated = config('b');
        rotated.url = "https://alias.example.com".into();
        let err = other.save(dir, rotated.clone(), key_id).unwrap_err();
        assert!(err.to_string().contains("already connected as 'codex'"));
        assert!(!err.to_string().contains(&rotated.token));
        assert!(!other.path(dir).unwrap().exists());
        assert_eq!(first.load(dir).unwrap().token, config('a').token);
        first.disconnect(dir).unwrap();
        other.save(dir, rotated.clone(), key_id).unwrap();
        assert_eq!(other.load(dir).unwrap().token, rotated.token);
    }

    #[test]
    fn concurrent_connects_for_one_key_have_exactly_one_winner() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("harnesses");
        let key_id = Uuid::new_v4();
        let start = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let connect = |name: &str| {
                let harness = name.parse::<Harness>().unwrap();
                start.wait();
                harness.save(&dir, config('c'), key_id)
            };
            let a = scope.spawn(move || connect("codex"));
            let b = scope.spawn(move || connect("cursor"));
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        let error = results.into_iter().find_map(Result::err).unwrap();
        assert!(error.to_string().contains("already connected"));
        assert_ne!(
            dir.join("codex.toml").exists(),
            dir.join("cursor.toml").exists()
        );
    }

    #[test]
    fn invalid_files_never_reveal_secrets_or_select_another_identity() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let a: Harness = "codex".parse().unwrap();
        let b: Harness = "cursor".parse().unwrap();
        a.save(dir, config('s'), Uuid::new_v4()).unwrap();
        fs::copy(a.path(dir).unwrap(), b.path(dir).unwrap()).unwrap();
        assert!(b.load(dir).is_err());
        fs::write(a.path(dir).unwrap(), "token = 'SENSITIVE").unwrap();
        let err = a.load(dir).err().unwrap();
        assert!(!format!("{err:#}").contains("SENSITIVE"));
        assert!(a.save(dir, config('y'), Uuid::new_v4()).is_err());
        b.disconnect(dir).unwrap();
        let err = b.save(dir, config('z'), Uuid::new_v4()).unwrap_err();
        assert!(err.to_string().contains("codex"));
        assert!(!format!("{err:#}").contains("SENSITIVE"));
        a.disconnect(dir).unwrap();
        b.save(dir, config('z'), Uuid::new_v4()).unwrap();
    }
}
