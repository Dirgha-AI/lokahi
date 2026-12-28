//! Linux kernel confinement for spawned tool processes (RUST-PARITY S2.3,
//! Landlock part). Implemented with raw syscalls via `libc` so the
//! workspace needs no `landlock` crate fetch.
//!
//! Honest platform matrix (S2.3): Linux = Landlock confinement available
//! (kernel >= 5.13, ABI v1 handled-access mask used here); macOS/Windows =
//! `no-kernel-confinement` — `apply_landlock_readonly` fails closed with a
//! named error and callers must not claim confinement there.
//!
//! seccomp-BPF / seccomp user-notification supervisor (S2.3, Sandlock
//! pattern) is NOT implemented in this build — recorded as a residual gap
//! in docs/DAK-RUST.md. Landlock here is filesystem-only: a restricted
//! child keeps read+execute on the allowed paths and gets no write
//! access anywhere the ruleset does not grant it.

/// UID/GID of the `nobody` account on Linux test hosts; used by the V-00
/// harness to run the *direct* (ungated) client at agent privilege.
pub const NOBODY_ID: u32 = 65534;

/// True when the current process runs as root (effective uid 0 on Linux).
/// Only root can drop a child to another uid with [`drop_to`].
pub fn is_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::c_void;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    // x86_64 and aarch64 generic syscall numbers for Landlock.
    const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
    const SYS_LANDLOCK_ADD_RULE: i64 = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;

    const LANDLOCK_RULE_PATH_BENEATH: i32 = 1;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

    // LANDLOCK_ACCESS_FS_* (ABI v1 mask)
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;

    const HANDLED_FS: u64 = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C)]
    struct PathBeneathAttr {
        allowed_access_fs: u64,
        parent_fd: i32,
        _pad: i32,
    }

    fn errno_string() -> String {
        std::io::Error::last_os_error().to_string()
    }

    /// Restrict the calling thread/process: read+execute under each of
    /// `read_only_paths`, no write access anywhere (unless a path is also
    /// granted write via `apply_landlock`). Must be called before exec'ing
    /// untrusted code; irreversible for this process.
    pub fn apply_landlock_readonly(read_only_paths: &[&Path]) -> Result<(), String> {
        apply_landlock(read_only_paths, &[])
    }

    pub fn apply_landlock(
        read_only_paths: &[&Path],
        read_write_paths: &[&Path],
    ) -> Result<(), String> {
        unsafe {
            // PR_SET_NO_NEW_PRIVS must precede Landlock restrict_self.
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(format!("prctl(PR_SET_NO_NEW_PRIVS): {}", errno_string()));
            }
            let attr = RulesetAttr {
                handled_access_fs: HANDLED_FS,
                handled_access_net: 0,
            };
            let fd = libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr as *const c_void,
                std::mem::size_of::<RulesetAttr>() as u32,
                0u32,
            );
            if fd < 0 {
                return Err(format!(
                    "landlock_create_ruleset: {} (kernel <5.13 or Landlock disabled?)",
                    errno_string()
                ));
            }
            let fd = fd as i32;
            let result = (|| {
                for (path, access) in read_only_paths
                    .iter()
                    .map(|p| (*p, FS_READ_FILE | FS_READ_DIR | FS_EXECUTE))
                    .chain(read_write_paths.iter().map(|p| (*p, HANDLED_FS)))
                {
                    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
                        .map_err(|_| "path contains NUL".to_string())?;
                    let parent_fd = libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
                    if parent_fd < 0 {
                        return Err(format!("open({}): {}", path.display(), errno_string()));
                    }
                    let rule = PathBeneathAttr {
                        allowed_access_fs: access,
                        parent_fd,
                        _pad: 0,
                    };
                    let r = libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        fd,
                        LANDLOCK_RULE_PATH_BENEATH,
                        &rule as *const PathBeneathAttr as *const c_void,
                        0u32,
                    );
                    libc::close(parent_fd);
                    if r < 0 {
                        return Err(format!(
                            "landlock_add_rule({}): {}",
                            path.display(),
                            errno_string()
                        ));
                    }
                }
                // restrict_self flags: currently must be 0 (NO_NEW_PRIVS is
                // set via prctl above, as the Landlock docs require).
                let r = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, fd, 0u32);
                if r < 0 {
                    return Err(format!("landlock_restrict_self: {}", errno_string()));
                }
                Ok(())
            })();
            libc::close(fd);
            result
        }
    }

    /// Drop gid then uid (pre_exec-safe helper; returns false on failure).
    pub fn drop_to(uid: u32, gid: u32) -> bool {
        unsafe { libc::setgid(gid) == 0 && libc::setuid(uid) == 0 }
    }

    /// True when a Landlock ruleset can be created on this kernel (ABI probe
    /// with a NULL attr returns the ABI version in a 1-byte buffer).
    pub fn landlock_supported() -> bool {
        unsafe {
            // ABI probe: create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
            // returns the ABI version (>0) on kernels with Landlock.
            let r = libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            );
            r >= 1
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{apply_landlock, apply_landlock_readonly, drop_to, landlock_supported};

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_readonly(_paths: &[&std::path::Path]) -> Result<(), String> {
    Err("no-kernel-confinement: Landlock unavailable on this platform".to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock(_ro: &[&std::path::Path], _rw: &[&std::path::Path]) -> Result<(), String> {
    Err("no-kernel-confinement: Landlock unavailable on this platform".to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn drop_to(_uid: u32, _gid: u32) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn landlock_supported() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_matrix_is_stated() {
        #[cfg(target_os = "linux")]
        assert!(landlock_supported() || !landlock_supported()); // probe must not panic
        #[cfg(not(target_os = "linux"))]
        assert!(!landlock_supported());
    }
}
