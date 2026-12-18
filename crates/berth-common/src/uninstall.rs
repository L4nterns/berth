use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Component, Path};

/// Returns `true` when the user entered an affirmative confirmation (`y` or `yes`).
pub fn is_confirm_yes(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Prompts the user for `[y/N]` confirmation on an interactive terminal.
/// Returns `None` when neither `/dev/tty` (on Unix) nor an interactive `stdin` is available.
pub fn prompt_interactive_confirm(prompt: &str) -> Option<bool> {
    #[cfg(unix)]
    {
        use std::io::{BufRead, BufReader};
        if let Ok(mut tty) = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
        {
            let _ = tty.write_all(prompt.as_bytes());
            let _ = tty.flush();
            let mut reader = BufReader::new(tty);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                return Some(is_confirm_yes(&line));
            }
        }
    }
    if io::stdin().is_terminal() {
        print!("{prompt}");
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            return Some(is_confirm_yes(&line));
        }
    }
    None
}

fn decide_uninstall_confirmation<F>(
    yes: bool,
    component: &str,
    items: &[String],
    ask: F,
) -> Result<bool, String>
where
    F: FnOnce(&str) -> Option<bool>,
{
    if items.is_empty() {
        println!("No {component} installation or data found.");
        return Ok(false);
    }
    println!("The following {component} items will be permanently removed:");
    for item in items {
        println!("  - {item}");
    }
    if yes {
        return Ok(true);
    }
    match ask("Proceed with complete uninstall? [y/N]: ") {
        Some(true) => Ok(true),
        Some(false) => {
            println!("Uninstall cancelled. Nothing was removed.");
            Ok(false)
        }
        None => Err(format!(
            "Non-interactive session: pass `--yes` (`-y`) to confirm complete uninstall of {component}."
        )),
    }
}

/// Prints the items scheduled for removal and asks for confirmation unless `yes` is `true`.
pub fn confirm_uninstall(yes: bool, component: &str, items: &[String]) -> Result<bool, String> {
    decide_uninstall_confirmation(yes, component, items, prompt_interactive_confirm)
}

/// Removes a file or symlink (including broken symlinks) if present.
/// Returns `Ok(true)` if an entry was removed, `Ok(false)` if it did not exist.
pub fn remove_path_if_exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(format!(
                    "Expected a file, refusing to remove directory '{}'.",
                    path.display()
                ));
            }
            let res = fs::remove_file(path);
            match res {
                Ok(()) => Ok(true),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(format!("Failed to remove '{}': {err}", path.display())),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("Failed to inspect '{}': {err}", path.display())),
    }
}

/// Removes a directory only if it already exists and is empty.
pub fn remove_empty_dir(path: &Path) {
    let _ = fs::remove_dir(path);
}

fn validate_uninstall_components(
    is_absolute: bool,
    has_parent_dir: bool,
    normals: &[String],
) -> Result<(), String> {
    if !is_absolute {
        return Err("Refusing to remove a relative data directory path.".to_string());
    }
    if has_parent_dir {
        return Err("Refusing to remove a path containing '..'.".to_string());
    }
    if normals.len() < 2 {
        return Err(
            "Refusing to remove a root or top-level system directory (too shallow).".to_string(),
        );
    }

    let first = normals[0].to_ascii_lowercase();
    let second = normals[1].to_ascii_lowercase();

    // Never allow removing Windows system roots or direct user home directories.
    if matches!(
        first.as_str(),
        "windows" | "program files" | "program files (x86)" | "programdata"
    ) {
        return Err("Refusing to remove a Windows system directory.".to_string());
    }
    if normals.len() == 2 && matches!(first.as_str(), "home" | "users") {
        return Err("Refusing to remove a user home directory.".to_string());
    }

    if normals.len() == 2 {
        let two_level = format!("{first}/{second}");
        if matches!(
            two_level.as_str(),
            "var/lib"
                | "var/log"
                | "var/cache"
                | "var/run"
                | "var/tmp"
                | "usr/local"
                | "usr/bin"
                | "usr/sbin"
                | "usr/lib"
                | "etc/systemd"
                | "opt/berth"
        ) {
            return Err(format!(
                "Refusing to remove protected system directory '/{two_level}'."
            ));
        }
    }

    Ok(())
}

/// Validates that `path` is safe to delete recursively during `uninstall`.
pub fn validate_uninstall_data_dir(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("Data directory path cannot be empty.".to_string());
    }
    let mut has_parent_dir = false;
    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => has_parent_dir = true,
            Component::Normal(seg) => normals.push(seg.to_string_lossy().into_owned()),
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
        }
    }
    validate_uninstall_components(path.is_absolute(), has_parent_dir, &normals)
        .map_err(|msg| format!("{msg} (path: '{}')", path.display()))?;
    if path.is_symlink() {
        return Err("Refusing to uninstall from a symlinked data directory.".to_string());
    }
    if path.try_exists().map_err(|e| e.to_string())? {
        let entries = fs::read_dir(path).map_err(|e| e.to_string())?;
        if entries.count() > 0
            && !["master.key", "berth.db"]
                .iter()
                .any(|name| fs::symlink_metadata(path.join(name)).is_ok_and(|m| m.is_file()))
        {
            return Err(format!("No Berth data found in '{}'.", path.display()));
        }
    }
    Ok(())
}

/// Never recursively delete an operator-supplied data directory. Preserve unrelated files.
pub fn remove_hub_data(dir: &Path) -> Result<(), String> {
    validate_uninstall_data_dir(dir)?;
    let blobs = dir.join("blobs");
    if blobs.is_symlink() {
        return Err("Refusing to remove a symlinked blob cache.".to_string());
    }
    for name in ["tmp", "sha256"] {
        let path = blobs.join(name);
        if let Err(err) = fs::remove_dir_all(&path) {
            if err.kind() != io::ErrorKind::NotFound {
                return Err(format!("Failed to remove '{}': {err}", path.display()));
            }
        }
    }
    remove_empty_dir(&blobs);
    for file in [
        "berth.db-wal",
        "berth.db-shm",
        "berth.db-journal",
        "berth.db",
        "master.key",
    ] {
        remove_path_if_exists(&dir.join(file))?;
    }
    remove_empty_dir(dir);
    Ok(())
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::remove_path_if_exists;
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    extern "C" {
        fn geteuid() -> u32;
    }

    pub fn is_root() -> bool {
        unsafe { geteuid() == 0 }
    }

    pub fn stop_and_remove_systemd_service(service_name: &str) -> Result<(), String> {
        let unit = format!("/etc/systemd/system/{service_name}.service");
        let wants = format!("/etc/systemd/system/multi-user.target.wants/{service_name}.service");
        let systemd_active = Path::new("/run/systemd/system").is_dir();
        if systemd_active && Path::new(&unit).exists() {
            let status = Command::new("systemctl")
                .args(["disable", "--now", service_name])
                .status()
                .map_err(|e| e.to_string())?;
            if !status.success() {
                return Err(format!("Failed to stop and disable {service_name}."));
            }
        }
        remove_path_if_exists(Path::new(&unit))?;
        remove_path_if_exists(Path::new(&wants))?;
        if systemd_active
            && !Command::new("systemctl")
                .arg("daemon-reload")
                .status()
                .map_err(|e| e.to_string())?
                .success()
        {
            return Err("Failed to reload systemd.".to_string());
        }
        Ok(())
    }

    pub const HUB_USER_MARKER: &str = "/etc/berth/hub.uid";

    // Only the installer-created account belongs to us. Never stop unrelated containers
    // or processes in order to free a numeric UID.
    pub fn remove_hub_user() -> Result<(), String> {
        let marker = Path::new(HUB_USER_MARKER);
        let uid = fs::read_to_string(marker).map_err(|e| e.to_string())?;
        let current = Command::new("id")
            .args(["-u", "berth"])
            .output()
            .map_err(|e| e.to_string())?;
        if current.status.success() {
            if uid.trim() != String::from_utf8_lossy(&current.stdout).trim() || uid.trim() == "0" {
                return Err("Hub user UID changed. Keeping the account.".to_string());
            }
            if !Command::new("userdel")
                .arg("berth")
                .status()
                .map_err(|e| e.to_string())?
                .success()
            {
                return Err(
                    "Could not remove Hub user. Check running processes before retrying."
                        .to_string(),
                );
            }
        }
        remove_path_if_exists(marker)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_yes_parsing() {
        assert!(is_confirm_yes("y"));
        assert!(is_confirm_yes("Y"));
        assert!(is_confirm_yes("  yes \r\n"));
        assert!(!is_confirm_yes(""));
        assert!(!is_confirm_yes("n"));
        assert!(!is_confirm_yes("no"));
        assert!(!is_confirm_yes("maybe"));
    }

    #[test]
    fn confirm_uninstall_decision_flow() {
        assert!(
            !decide_uninstall_confirmation(true, "berth-hub", &[], |_| unreachable!()).unwrap()
        );
        let items = vec!["binary: /opt/berth/bin/berth-hub".to_string()];
        assert!(
            decide_uninstall_confirmation(true, "berth-hub", &items, |_| unreachable!()).unwrap()
        );
        assert!(decide_uninstall_confirmation(false, "berth-hub", &items, |_| Some(true)).unwrap());
        assert!(
            !decide_uninstall_confirmation(false, "berth-hub", &items, |_| Some(false)).unwrap()
        );
        assert!(decide_uninstall_confirmation(false, "berth-hub", &items, |_| None).is_err());
    }

    #[test]
    fn validate_uninstall_components_safety() {
        assert!(validate_uninstall_components(
            false,
            false,
            &["var".into(), "lib".into(), "berth-hub".into()]
        )
        .is_err());
        assert!(validate_uninstall_components(
            true,
            true,
            &["var".into(), "lib".into(), "berth-hub".into()]
        )
        .is_err());
        assert!(validate_uninstall_components(true, false, &[]).is_err());
        assert!(validate_uninstall_components(true, false, &["var".into()]).is_err());
        assert!(validate_uninstall_components(true, false, &["var".into(), "lib".into()]).is_err());
        assert!(
            validate_uninstall_components(true, false, &["opt".into(), "berth".into()]).is_err()
        );
        assert!(
            validate_uninstall_components(true, false, &["home".into(), "alice".into()]).is_err()
        );
        assert!(
            validate_uninstall_components(true, false, &["Users".into(), "alice".into()]).is_err()
        );
        assert!(
            validate_uninstall_components(true, false, &["Windows".into(), "System32".into()])
                .is_err()
        );

        assert!(validate_uninstall_components(
            true,
            false,
            &["var".into(), "lib".into(), "berth-hub".into()]
        )
        .is_ok());
        assert!(
            validate_uninstall_components(true, false, &["srv".into(), "berth-hub".into()]).is_ok()
        );
        assert!(validate_uninstall_components(
            true,
            false,
            &[
                "Users".into(),
                "alice".into(),
                ".local".into(),
                "share".into(),
                "berth-hub".into()
            ]
        )
        .is_ok());
        assert!(validate_uninstall_components(
            true,
            false,
            &[
                "Users".into(),
                "alice".into(),
                "AppData".into(),
                "Local".into(),
                "Berth".into(),
                "hub-data".into()
            ]
        )
        .is_ok());
    }

    #[test]
    fn uninstall_removes_only_hub_owned_data() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("hub");
        fs::create_dir_all(dir.join("blobs/sha256")).unwrap();
        fs::write(dir.join("personal.txt"), "keep").unwrap();
        assert!(remove_hub_data(&dir).is_err());
        assert!(remove_path_if_exists(&dir).is_err());
        fs::write(dir.join("berth.db"), "").unwrap();
        fs::write(dir.join("master.key"), "").unwrap();
        remove_hub_data(&dir).unwrap();
        assert!(!dir.join("berth.db").exists());
        assert!(!dir.join("blobs").exists());
        assert!(!dir.join("master.key").exists());
        assert_eq!(
            fs::read_to_string(dir.join("personal.txt")).unwrap(),
            "keep"
        );
    }
}
