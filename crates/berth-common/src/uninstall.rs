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
            let res = if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            };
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
        .map_err(|msg| format!("{msg} (path: '{}')", path.display()))
}

/// Extracts a 64-character hex Docker container ID from Linux `/proc/<pid>/cgroup` contents.
pub fn parse_cgroup_docker_container_id(cgroup_contents: &str) -> Option<String> {
    for line in cgroup_contents.lines() {
        if let Some(idx) = line.find("docker-") {
            let rest = &line[idx + "docker-".len()..];
            if let Some(hex) = rest.strip_suffix(".scope") {
                if is_container_id_hex(hex) {
                    return Some(hex.to_ascii_lowercase());
                }
            }
            if let Some(end) = rest.find(".scope") {
                let hex = &rest[..end];
                if is_container_id_hex(hex) {
                    return Some(hex.to_ascii_lowercase());
                }
            }
        }
        if let Some(idx) = line.find("/docker/") {
            let rest = &line[idx + "/docker/".len()..];
            let hex = rest.split('/').next().unwrap_or("");
            if is_container_id_hex(hex) {
                return Some(hex.to_ascii_lowercase());
            }
        }
    }
    None
}

fn is_container_id_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::{
        parse_cgroup_docker_container_id, prompt_interactive_confirm, remove_path_if_exists,
    };
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::fs;
    use std::io;
    use std::path::Path;
    use std::process::Command;

    extern "C" {
        fn geteuid() -> u32;
    }

    pub fn is_root() -> bool {
        unsafe { geteuid() == 0 }
    }

    pub fn stop_and_remove_systemd_service(service_name: &str) {
        let unit_file = format!("/etc/systemd/system/{service_name}.service");
        let wants_link =
            format!("/etc/systemd/system/multi-user.target.wants/{service_name}.service");
        let systemd_active = Path::new("/run/systemd/system").is_dir();

        if systemd_active {
            let _ = Command::new("systemctl")
                .args(["disable", "--now", service_name])
                .output();
        }
        let _ = remove_path_if_exists(Path::new(&unit_file));
        let _ = remove_path_if_exists(Path::new(&wants_link));
        if systemd_active {
            let _ = Command::new("systemctl").arg("daemon-reload").output();
            let _ = Command::new("systemctl")
                .args(["reset-failed", service_name])
                .output();
        }
    }

    fn delete_berth_group_if_present() {
        let has_group = Command::new("getent")
            .args(["group", "berth"])
            .output()
            .is_ok_and(|o| o.status.success());
        if has_group {
            let _ = Command::new("groupdel").arg("berth").output();
        }
    }

    fn lookup_docker_containers() -> HashMap<String, String> {
        let mut map = HashMap::new();
        let Ok(out) = Command::new("docker")
            .args(["ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"])
            .output()
        else {
            return map;
        };
        if !out.status.success() {
            return map;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut parts = line.split_whitespace();
            if let (Some(id), Some(name)) = (parts.next(), parts.next()) {
                map.insert(id.to_ascii_lowercase(), name.to_string());
            }
        }
        map
    }

    fn map_docker_pids_via_top(
        uid_str: &str,
        cid_to_name: &HashMap<String, String>,
    ) -> HashMap<u32, String> {
        let mut pid_to_container = HashMap::new();
        for (cid, name) in cid_to_name {
            let Ok(out) = Command::new("docker")
                .args(["top", cid.as_str(), "-eo", "uid,pid"])
                .output()
            else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                let mut parts = line.split_whitespace();
                if let (Some(u), Some(p)) = (parts.next(), parts.next()) {
                    if u == uid_str || u == "berth" {
                        if let Ok(pid) = p.parse::<u32>() {
                            pid_to_container.insert(pid, name.clone());
                        }
                    }
                }
            }
        }
        pid_to_container
    }

    fn classify_uid_holders(uid: u32) -> (Vec<String>, Vec<String>) {
        let uid_str = uid.to_string();
        let Ok(out) = Command::new("ps")
            .args(["-u", uid_str.as_str(), "-o", "pid=,comm="])
            .output()
        else {
            return (Vec::new(), Vec::new());
        };
        if !out.status.success() {
            return (Vec::new(), Vec::new());
        }

        let mut procs: Vec<(u32, String)> = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            if let (Some(pid_s), Some(comm)) = (parts.next(), parts.next()) {
                if let Ok(pid) = pid_s.trim().parse::<u32>() {
                    procs.push((pid, comm.trim().to_string()));
                }
            }
        }
        if procs.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let cid_to_name = lookup_docker_containers();
        let mut containers = BTreeSet::new();
        let mut unresolved_pids = HashSet::new();
        let mut pid_comms = HashMap::new();

        for (pid, comm) in procs {
            pid_comms.insert(pid, comm);
            let cg = match fs::read_to_string(format!("/proc/{pid}/cgroup")) {
                Ok(text) => text,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => String::new(),
            };
            if let Some(cid) = parse_cgroup_docker_container_id(&cg) {
                if let Some(name) = cid_to_name.get(&cid) {
                    containers.insert(name.clone());
                } else {
                    unresolved_pids.insert(pid);
                }
            } else {
                unresolved_pids.insert(pid);
            }
        }

        if !unresolved_pids.is_empty() && !cid_to_name.is_empty() {
            let top_map = map_docker_pids_via_top(&uid_str, &cid_to_name);
            let mut still_unresolved = HashSet::new();
            for pid in unresolved_pids {
                if let Some(name) = top_map.get(&pid) {
                    containers.insert(name.clone());
                } else if Path::new(&format!("/proc/{pid}")).exists() {
                    still_unresolved.insert(pid);
                }
            }
            unresolved_pids = still_unresolved;
        } else {
            unresolved_pids.retain(|pid| Path::new(&format!("/proc/{pid}")).exists());
        }

        let mut non_container_procs: Vec<String> = unresolved_pids
            .into_iter()
            .map(|pid| {
                let comm = pid_comms.get(&pid).map(String::as_str).unwrap_or("unknown");
                format!("PID {pid} ({comm})")
            })
            .collect();
        non_container_procs.sort();

        (containers.into_iter().collect(), non_container_procs)
    }

    fn format_manual_restart_cmd(containers: &[String]) -> String {
        let joined = containers.join(" ");
        format!("docker stop {joined} && sudo userdel berth && docker start {joined}")
    }

    /// Removes the `berth` system user and group cleanly on Linux.
    ///
    /// Never uses `userdel -f`. If another Docker container (e.g. postgres/redis) shares the same
    /// numeric UID, lists those containers and asks interactively whether to temporarily stop them,
    /// remove the `berth` user, and immediately restart them.
    pub fn remove_berth_system_user_interactive() {
        let id_out = match Command::new("id").args(["-u", "berth"]).output() {
            Ok(out) if out.status.success() => out,
            _ => {
                delete_berth_group_if_present();
                return;
            }
        };
        let uid: u32 = match String::from_utf8_lossy(&id_out.stdout).trim().parse() {
            Ok(v) => v,
            Err(_) => return,
        };

        match Command::new("userdel").arg("berth").output() {
            Ok(out) if out.status.success() => {
                delete_berth_group_if_present();
                println!("Removed system user 'berth'.");
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let (containers, non_container_procs) = classify_uid_holders(uid);

                if !non_container_procs.is_empty() || containers.is_empty() {
                    eprintln!("WARN: Could not remove system user 'berth' (UID {uid}): {stderr}");
                    if !non_container_procs.is_empty() {
                        eprintln!(
                            "Blocking host process(es): {}",
                            non_container_procs.join(", ")
                        );
                    }
                    eprintln!("Stop those process(es) and run `sudo userdel berth` manually.");
                    return;
                }

                println!(
                    "System user 'berth' (UID {uid}) is currently shared by Docker container(s):"
                );
                for name in &containers {
                    println!("  - {name}");
                }

                let manual_cmd = format_manual_restart_cmd(&containers);
                match prompt_interactive_confirm(
                    "Temporarily stop these container(s), remove user 'berth', and restart them immediately? [y/N]: ",
                ) {
                    Some(true) => {
                        let mut stopped = Vec::new();
                        let mut stop_failed = false;
                        for name in &containers {
                            match Command::new("docker").args(["stop", name.as_str()]).output() {
                                Ok(o) if o.status.success() => stopped.push(name.clone()),
                                Ok(o) => {
                                    eprintln!(
                                        "WARN: Failed to stop container '{name}': {}",
                                        String::from_utf8_lossy(&o.stderr).trim()
                                    );
                                    stop_failed = true;
                                }
                                Err(err) => {
                                    eprintln!("WARN: Failed to stop container '{name}': {err}");
                                    stop_failed = true;
                                }
                            }
                        }

                        let del_result = if !stop_failed {
                            match Command::new("userdel").arg("berth").output() {
                                Ok(o) if o.status.success() => {
                                    delete_berth_group_if_present();
                                    Ok(())
                                }
                                Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
                                Err(err) => Err(err.to_string()),
                            }
                        } else {
                            Err("skipped because not all containers stopped cleanly".to_string())
                        };

                        // Unconditionally restart every container we stopped.
                        let mut start_failures = Vec::new();
                        for name in &stopped {
                            match Command::new("docker").args(["start", name.as_str()]).output() {
                                Ok(o) if o.status.success() => {}
                                Ok(o) => start_failures.push(format!(
                                    "{name} ({})",
                                    String::from_utf8_lossy(&o.stderr).trim()
                                )),
                                Err(err) => start_failures.push(format!("{name} ({err})")),
                            }
                        }

                        match del_result {
                            Ok(()) => println!("Removed system user 'berth'."),
                            Err(msg) => {
                                eprintln!("WARN: Could not remove system user 'berth': {msg}");
                            }
                        }
                        if start_failures.is_empty() {
                            if !stopped.is_empty() {
                                println!("Restarted container(s): {}", stopped.join(", "));
                            }
                        } else {
                            eprintln!(
                                "WARN: Failed to restart container(s): {}",
                                start_failures.join(", ")
                            );
                        }
                    }
                    Some(false) => {
                        println!("Skipped stopping containers; kept system user 'berth'.");
                        println!("To remove it manually later, run:\n  {manual_cmd}");
                    }
                    None => {
                        eprintln!(
                            "WARN: Non-interactive terminal; kept system user 'berth' without stopping running containers."
                        );
                        eprintln!("To remove it manually, run:\n  {manual_cmd}");
                    }
                }
            }
            Err(err) => {
                eprintln!("WARN: Failed to invoke 'userdel berth': {err}");
            }
        }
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
    fn parse_docker_cgroup_ids() {
        let id = "f1525a80ea3e57e2549945ec86895502d4b60151513f39c79f7297846f1abc8d";
        let cg_v2 = format!("0::/system.slice/docker-{id}.scope\n");
        assert_eq!(
            parse_cgroup_docker_container_id(&cg_v2).as_deref(),
            Some(id)
        );

        let cg_v1 = format!("12:memory:/docker/{id}\n");
        assert_eq!(
            parse_cgroup_docker_container_id(&cg_v1).as_deref(),
            Some(id)
        );

        let host_cg = "0::/system.slice/ssh.service\n";
        assert_eq!(parse_cgroup_docker_container_id(host_cg), None);
    }
}
