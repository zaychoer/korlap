use crate::state::{AppState, ForgeProvider};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};

use super::helpers::{
    extract_forge_nwo, forge_cmd_with_auth, git_cmd_with_forge_auth,
    inject_shell_env, resolve_forge_token, strip_ansi,
};

/// PID of the in-flight `glab auth login` process, or 0 if none.
static GL_AUTH_PID: AtomicU32 = AtomicU32::new(0);

// ── GitLab profile commands ─────────────────────────────────────────

#[derive(Clone, serde::Serialize)]
pub struct GlProfile {
    pub login: String,
    pub active: bool,
}

#[tauri::command]
pub fn list_gl_profiles() -> Result<Vec<GlProfile>, String> {
    // glab auth status outputs per-host info to stderr.
    // Parse "Logged in to gitlab.com as <username>" lines.
    let mut cmd = std::process::Command::new("glab");
    cmd.args(["auth", "status"]);
    inject_shell_env(&mut cmd);
    let output = cmd.output().map_err(|e| format!("Failed to run glab: {}", e))?;

    // glab writes auth status to stderr
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{}\n{}", stderr, stdout);

    let mut profiles = Vec::new();
    for line in combined.lines() {
        let line = strip_ansi(line);
        // Pattern: "Logged in to gitlab.com as <username> ..."
        if let Some(rest) = line.strip_prefix("Logged in to gitlab.com as ") {
            // After the username there's typically " (..." or end of line
            let login = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if !login.is_empty() {
                profiles.push(GlProfile {
                    login,
                    active: true, // glab doesn't have multi-account switching like gh
                });
            }
        }
    }

    Ok(profiles)
}

// ── GitLab onboarding commands ──────────────────────────────────────

#[derive(Clone, serde::Serialize)]
pub struct GlCliStatus {
    pub installed: bool,
    pub authenticated: bool,
    pub profiles: Vec<GlProfile>,
}

#[tauri::command]
pub fn check_gl_cli() -> Result<GlCliStatus, String> {
    let mut cmd = std::process::Command::new("glab");
    cmd.arg("--version");
    inject_shell_env(&mut cmd);
    let version_result = cmd.output();

    let installed = match version_result {
        Ok(ref o) => o.status.success(),
        Err(_) => false,
    };

    if !installed {
        return Ok(GlCliStatus {
            installed: false,
            authenticated: false,
            profiles: vec![],
        });
    }

    let profiles = list_gl_profiles()?;
    let authenticated = !profiles.is_empty();

    Ok(GlCliStatus {
        installed,
        authenticated,
        profiles,
    })
}

#[tauri::command]
pub async fn gl_auth_login(app_handle: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        use std::io::BufRead;

        let mut cmd = std::process::Command::new("glab");
        cmd.args([
            "auth", "login",
            "--hostname", "gitlab.com",
            "--web",
        ]);
        inject_shell_env(&mut cmd);
        cmd.stdin(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| format!("Failed to start glab auth login: {}", e))?;
        GL_AUTH_PID.store(child.id(), Ordering::SeqCst);

        // Read stderr to capture the one-time code and URL.
        if let Some(stderr) = child.stderr.take() {
            let reader = std::io::BufReader::new(stderr);
            for line in reader.lines() {
                let line = match line {
                    Ok(l) => strip_ansi(&l),
                    Err(_) => break,
                };
                // Extract URL and open in browser
                if let Some(url) = line.split_whitespace().find(|w| w.starts_with("https://gitlab.com")) {
                    let _ = std::process::Command::new("open").arg(url).spawn();
                }
                // Extract device code (pattern: XXXX-XXXX, alphanumeric)
                for word in line.split_whitespace() {
                    let parts: Vec<&str> = word.split('-').collect();
                    if parts.len() == 2
                        && parts[0].len() == 4
                        && parts[1].len() == 4
                        && parts[0].chars().all(|c| c.is_ascii_alphanumeric())
                        && parts[1].chars().all(|c| c.is_ascii_alphanumeric())
                    {
                        let _ = app_handle.emit("gl-auth-code", word.to_string());
                    }
                }
            }
        }

        let status = child.wait().map_err(|e| format!("glab auth login failed: {}", e))?;
        GL_AUTH_PID.store(0, Ordering::SeqCst);
        if !status.success() {
            return Err("GitLab authentication was cancelled or failed.".to_string());
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("Task failed: {}", e))?
}

#[tauri::command]
pub fn cancel_gl_auth_login() -> Result<(), String> {
    let pid = GL_AUTH_PID.swap(0, Ordering::SeqCst);
    if pid != 0 {
        let _ = std::process::Command::new("kill")
            .arg(pid.to_string())
            .output();
    }
    Ok(())
}

// ── GitLab repo commands ────────────────────────────────────────────

#[derive(Clone, serde::Serialize)]
pub struct GlRepoEntry {
    pub full_name: String,
    pub description: String,
    pub is_fork: bool,
    pub clone_url: String,
    pub updated_at: String,
}

#[tauri::command]
pub async fn list_gl_repos(profile: String, search: Option<String>) -> Result<Vec<GlRepoEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let token = resolve_forge_token(ForgeProvider::GitLab, &Some(profile.clone()));

        let mut cmd = std::process::Command::new("glab");
        cmd.args([
            "repo",
            "list",
            "--json",
            "nameWithOwner,description,forkedFrom,sshUrl,updatedAt",
            "--per-page",
            "100",
        ]);
        inject_shell_env(&mut cmd);
        if let Some(ref t) = token {
            cmd.env("GITLAB_TOKEN", t);
        }

        let output = cmd.output().map_err(|e| format!("Failed to run glab: {}", e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("glab repo list failed: {}", stderr));
        }

        let arr: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)
            .map_err(|e| format!("Failed to parse glab output: {}", e))?;

        let search_lower = search.as_deref().unwrap_or("").to_lowercase();

        let mut repos: Vec<GlRepoEntry> = arr
            .into_iter()
            .filter_map(|v| {
                let full_name = v.get("nameWithOwner")?.as_str()?.to_string();
                let description = v
                    .get("description")
                    .and_then(|d| d.as_str())
                    .unwrap_or("")
                    .to_string();
                let is_fork = v.get("forkedFrom").map(|f| !f.is_null()).unwrap_or(false);
                let clone_url = v.get("sshUrl").and_then(|u| u.as_str()).unwrap_or("").to_string();
                let updated_at = v
                    .get("updatedAt")
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string();

                if !search_lower.is_empty()
                    && !full_name.to_lowercase().contains(&search_lower)
                    && !description.to_lowercase().contains(&search_lower)
                {
                    return None;
                }

                Some(GlRepoEntry {
                    full_name,
                    description,
                    is_fork,
                    clone_url,
                    updated_at,
                })
            })
            .collect();

        repos.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(repos)
    })
    .await
    .map_err(|e| format!("Task failed: {}", e))?
}

#[tauri::command]
pub fn clone_gl_repo(
    clone_url: String,
    repo_name: String,
    dest_path: Option<String>,
    profile: String,
    state: State<'_, Arc<Mutex<AppState>>>,
) -> Result<super::repo::RepoDetail, String> {
    let token = resolve_forge_token(ForgeProvider::GitLab, &Some(profile.clone()));

    let dest = if let Some(p) = dest_path {
        std::path::PathBuf::from(p)
    } else {
        let home = std::env::var("HOME").map_err(|_| "Cannot determine HOME directory")?;
        std::path::PathBuf::from(home).join("Developer").join(&repo_name)
    };

    if dest.exists() {
        if dest.join(".git").exists() {
            return super::repo::register_repo(dest, Some(profile), state);
        }
        return Err(format!("Destination already exists: {}", dest.display()));
    }

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory: {}", e))?;
    }

    let mut cmd = git_cmd_with_forge_auth(&dest.parent().unwrap_or(&dest), ForgeProvider::GitLab, &token);
    cmd.args(["clone", &clone_url, &dest.to_string_lossy()]);

    let output = cmd.output().map_err(|e| format!("Failed to run git clone: {}", e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git clone failed: {}", stderr));
    }

    super::repo::register_repo(dest, Some(profile), state)
}

#[tauri::command]
pub fn create_gl_repo(
    name: String,
    private: bool,
    description: Option<String>,
    profile: String,
    state: State<'_, Arc<Mutex<AppState>>>,
) -> Result<super::repo::RepoDetail, String> {
    let token = resolve_forge_token(ForgeProvider::GitLab, &Some(profile.clone()));

    let full_name = format!("{}/{}", profile, name);

    // Create the repo on GitLab
    let mut cmd = std::process::Command::new("glab");
    cmd.args(["repo", "create", &full_name]);
    if private {
        cmd.arg("--private");
    } else {
        cmd.arg("--public");
    }
    if let Some(ref desc) = description {
        if !desc.is_empty() {
            cmd.args(["-d", desc]);
        }
    }
    cmd.arg("--readme");
    inject_shell_env(&mut cmd);
    if let Some(ref t) = token {
        cmd.env("GITLAB_TOKEN", t);
    }

    let output = cmd.output().map_err(|e| format!("Failed to run glab: {}", e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("Failed to create repository: {}", stderr));
    }

    // Clone the newly created repo
    let clone_url = format!("git@gitlab.com:{}.git", full_name);
    clone_gl_repo(clone_url, name, None, profile, state)
}

/// Check which connected GL profile has access to the repo at `path`.
#[tauri::command]
pub async fn check_repo_gl_access(path: String, profiles: Vec<String>) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = std::path::PathBuf::from(&path)
            .canonicalize()
            .map_err(|e| format!("Invalid path: {}", e))?;

        let nwo = match extract_forge_nwo(&path, ForgeProvider::GitLab) {
            Some(nwo) => nwo,
            None => return Ok(None),
        };

        for profile in &profiles {
            let token = resolve_forge_token(ForgeProvider::GitLab, &Some(profile.clone()));
            let mut cmd = std::process::Command::new("glab");
            cmd.args(["repo", "view", &nwo]);
            inject_shell_env(&mut cmd);
            if let Some(ref t) = token {
                cmd.env("GITLAB_TOKEN", t);
            }
            let output = cmd.output().map_err(|e| format!("Failed to run glab: {}", e))?;
            if output.status.success() {
                return Ok(Some(profile.clone()));
            }
        }

        Ok(None)
    })
    .await
    .map_err(|e| format!("Task failed: {}", e))?
}

// ── MR commands ─────────────────────────────────────────────────────

#[tauri::command]
pub async fn get_mr_status(
    workspace_id: String,
    state: State<'_, Arc<Mutex<AppState>>>,
) -> Result<super::github::PrStatus, String> {
    let (worktree_path, fallback_branch, forge_profile) = {
        let st = state.lock().map_err(|e| e.to_string())?;
        let ws = st.workspaces.get(&workspace_id).ok_or("Workspace not found")?;
        let repo = st.repos.get(&ws.repo_id).ok_or("Repo not found")?;
        (ws.worktree_path.clone(), ws.branch.clone(), repo.forge_profile.clone())
    };

    let branch = std::process::Command::new("git")
        .args(["branch", "--show-current"])
        .current_dir(&worktree_path)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or(fallback_branch);

    let gl_token = resolve_forge_token(ForgeProvider::GitLab, &forge_profile);

    tauri::async_runtime::spawn_blocking(move || {
        let mut cmd = forge_cmd_with_auth(&worktree_path, ForgeProvider::GitLab, &gl_token);
        cmd.args([
            "mr", "view", &branch,
            "--json", "state,web_url,iid,title,mergeable,additions,deletions",
        ]);
        let output = cmd.output().map_err(|e| format!("Failed to run glab: {}", e))?;

        if !output.status.success() {
            return Ok(super::github::PrStatus {
                state: "none".into(),
                url: String::new(),
                number: 0,
                title: String::new(),
                checks: "none".into(),
                mergeable: "unknown".into(),
                additions: 0,
                deletions: 0,
                ahead_by: 0,
            });
        }

        let v: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| format!("Failed to parse glab output: {}", e))?;

        let mr_state = v.get("state").and_then(|s| s.as_str()).unwrap_or("opened").to_lowercase();
        // Normalize GitLab states to match our PrStatus enum
        let state = match mr_state.as_str() {
            "opened" => "open",
            "merged" => "merged",
            "closed" => "closed",
            _ => "open",
        };
        let url = v.get("web_url").and_then(|s| s.as_str()).unwrap_or("").to_string();
        let number = v.get("iid").and_then(|n| n.as_i64()).unwrap_or(0);
        let title = v.get("title").and_then(|s| s.as_str()).unwrap_or("").to_string();
        let additions = v.get("additions").and_then(|n| n.as_i64()).unwrap_or(0);
        let deletions = v.get("deletions").and_then(|n| n.as_i64()).unwrap_or(0);
        let mergeable = if v.get("mergeable").and_then(|b| b.as_bool()).unwrap_or(false) {
            "mergeable"
        } else {
            "conflicting"
        };

        // Count unpushed commits
        let ahead_by = {
            let rev_output = std::process::Command::new("git")
                .args(["rev-list", "--count", &format!("origin/{}..{}", branch, branch)])
                .current_dir(&worktree_path)
                .output();
            match rev_output {
                Ok(o) if o.status.success() => {
                    String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().unwrap_or(0)
                }
                _ => 0,
            }
        };

        Ok(super::github::PrStatus {
            state: state.to_string(),
            url,
            number,
            title,
            checks: "none".to_string(), // GitLab pipelines need separate API call
            mergeable: mergeable.to_string(),
            additions,
            deletions,
            ahead_by,
        })
    })
    .await
    .map_err(|e| format!("Task failed: {}", e))?
}

#[tauri::command]
pub fn get_mr_template(
    repo_id: String,
    state: State<'_, Arc<Mutex<AppState>>>,
) -> Result<String, String> {
    let repo_path = {
        let st = state.lock().map_err(|e| e.to_string())?;
        let repo = st.repos.get(&repo_id).ok_or("Repo not found")?;
        repo.path.clone()
    };

    let candidates = [
        ".gitlab/merge_request_templates/Default.md",
        ".gitlab/merge_request_templates/default.md",
        "docs/merge_request_template.md",
        "MERGE_REQUEST_TEMPLATE.md",
    ];

    for candidate in candidates {
        let path = repo_path.join(candidate);
        if path.exists() {
            if let Ok(content) = std::fs::read_to_string(&path) {
                return Ok(content);
            }
        }
    }

    Ok(String::new())
}

#[tauri::command]
pub async fn gl_mr_merge(
    workspace_id: String,
    mr_number: i64,
    state: State<'_, Arc<Mutex<AppState>>>,
) -> Result<(), String> {
    let (worktree_path, forge_profile) = {
        let st = state.lock().map_err(|e| e.to_string())?;
        let ws = st.workspaces.get(&workspace_id).ok_or("Workspace not found")?;
        let repo = st.repos.get(&ws.repo_id).ok_or("Repo not found")?;
        (ws.worktree_path.clone(), repo.forge_profile.clone())
    };

    let gl_token = resolve_forge_token(ForgeProvider::GitLab, &forge_profile);

    tauri::async_runtime::spawn_blocking(move || {
        let mut cmd = forge_cmd_with_auth(&worktree_path, ForgeProvider::GitLab, &gl_token);
        cmd.args(["mr", "merge", &mr_number.to_string(), "--squash", "--remove-source-branch=false"]);

        let output = cmd.output().map_err(|e| format!("Failed to run glab mr merge: {}", e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("glab mr merge failed: {}", stderr.trim()));
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("Task failed: {}", e))?
}
