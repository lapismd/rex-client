//! Finding the local Rex Server's socket.

use std::path::PathBuf;

/// The default socket for this process's environment and OS.
pub fn default_socket_path() -> Option<PathBuf> {
    resolve_socket_path(std::env::consts::OS, |name| std::env::var(name).ok())
}

/// Resolves the socket from `REX_SERVER` (a path or `unix://` URL), else the
/// per-OS default. Returns `None` when `REX_SERVER` names a non-Unix
/// endpoint or no location is known.
pub fn resolve_socket_path(os: &str, env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(server) = env("REX_SERVER").filter(|value| !value.is_empty()) {
        if let Some(path) = server.strip_prefix("unix://") {
            return Some(PathBuf::from(path));
        }
        if server.contains("://") {
            return None;
        }
        return Some(PathBuf::from(server));
    }
    match os {
        "macos" => env("HOME").map(|home| {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("rex")
                .join("server.sock")
        }),
        "windows" => None,
        _ => env("XDG_RUNTIME_DIR").map(|dir| PathBuf::from(dir).join("rex").join("server.sock")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn rex_server_wins() {
        assert_eq!(
            resolve_socket_path(
                "macos",
                env(&[("REX_SERVER", "unix:///tmp/r.sock"), ("HOME", "/h")])
            ),
            Some(PathBuf::from("/tmp/r.sock"))
        );
        assert_eq!(
            resolve_socket_path("linux", env(&[("REX_SERVER", "/run/rex.sock")])),
            Some(PathBuf::from("/run/rex.sock"))
        );
        assert_eq!(
            resolve_socket_path("linux", env(&[("REX_SERVER", "tcp://127.0.0.1:7297")])),
            None
        );
    }

    #[test]
    fn per_os_defaults() {
        assert_eq!(
            resolve_socket_path("macos", env(&[("HOME", "/Users/a")])),
            Some(PathBuf::from(
                "/Users/a/Library/Application Support/rex/server.sock"
            ))
        );
        assert_eq!(
            resolve_socket_path("linux", env(&[("XDG_RUNTIME_DIR", "/run/user/1000")])),
            Some(PathBuf::from("/run/user/1000/rex/server.sock"))
        );
        assert_eq!(resolve_socket_path("linux", env(&[])), None);
    }
}
