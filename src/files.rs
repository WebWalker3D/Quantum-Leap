// SPDX-License-Identifier: CPAL-1.0
//
// The contents of this file are subject to the Common Public Attribution License Version 1.0
// (the “License”); you may not use this file except in compliance with the License. You may
// obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
// based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
// cover use of software over a computer network and provide for limited attribution for the
// Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
// B.
// Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
// OF ANY KIND, either express or implied. See the License for the specific language governing
// rights and limitations under the License.
// The Original Code is Quantum Leap.
// The Original Developer is the Initial Developer.
// The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
// written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
// Contributor: none designated in this notice.

//! POSIX CLI file operations. Configured ancestors, root and the effective UID
//! are trusted. The final input component and output parent are opened no-follow.

#[cfg(unix)]
mod posix {
    use rustix::fd::OwnedFd;
    use rustix::fs::{AtFlags, Mode, OFlags, fstat, linkat, mkdirat, open, openat, unlinkat};
    use rustix::process::geteuid;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use zeroize::Zeroizing;

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    fn trusted_owner(owner: u32, effective_uid: u32) -> bool {
        owner == effective_uid || owner == 0
    }

    pub fn read_regular(path: &Path, max: usize, secret: bool) -> io::Result<Vec<u8>> {
        read_with_policy(path, max, secret, false)
    }

    /// Public pin files are readable, but their integrity is a trust boundary.
    pub fn read_pin(path: &Path, max: usize) -> io::Result<Vec<u8>> {
        read_with_policy(path, max, false, true)
    }

    fn read_with_policy(
        path: &Path,
        max: usize,
        secret: bool,
        trusted: bool,
    ) -> io::Result<Vec<u8>> {
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        let mut file = File::from(open(path, flags, Mode::empty())?);
        let info = file.metadata()?;
        if !info.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "input must be a regular file",
            ));
        }
        let uid = geteuid().as_raw();
        if secret && (info.mode() & 0o077 != 0 || !trusted_owner(info.uid(), uid)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private seed requires trusted owner and owner-only access",
            ));
        }
        if trusted && (info.mode() & 0o022 != 0 || !trusted_owner(info.uid(), uid)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer pin requires trusted owner and no group/other write access",
            ));
        }
        let oversized =
            || io::Error::new(io::ErrorKind::InvalidData, "input exceeds file size limit");
        if info.len() > max as u64 {
            return Err(oversized());
        }
        // Reserve the whole limit for a seed so its bytes need not be copied
        // through progressively larger heap allocations. Wipe on read errors.
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(if secret { max } else { info.len() as usize })?;
        (&mut file).take(max as u64).read_to_end(&mut bytes)?;
        let mut extra = Zeroizing::new([0u8; 1]);
        if file.read(&mut extra[..])? != 0 {
            return Err(oversized());
        }
        Ok(std::mem::take(&mut *bytes))
    }

    struct Stage<'a> {
        parent: &'a OwnedFd,
        name: String,
        dir: OwnedFd,
    }

    impl<'a> Stage<'a> {
        fn create(parent: &'a OwnedFd, destination: &OsStr) -> io::Result<Self> {
            for _ in 0..32 {
                let mut random = [0; 16];
                getrandom::fill(&mut random).map_err(io::Error::other)?;
                // A staging name must never be the requested final name.
                let prefix = if destination.as_bytes().starts_with(b".") {
                    "_qlp-"
                } else {
                    ".qlp-"
                };
                let name = format!("{prefix}{:032x}", u128::from_be_bytes(random));
                match mkdirat(parent, name.as_str(), Mode::RWXU) {
                    Ok(()) => {}
                    Err(rustix::io::Errno::EXIST) => continue,
                    Err(e) => return Err(e.into()),
                }
                match openat(parent, name.as_str(), DIR, Mode::empty()) {
                    Ok(dir) => return Ok(Self { parent, name, dir }),
                    Err(e) => {
                        let _ = unlinkat(parent, name.as_str(), AtFlags::REMOVEDIR);
                        return Err(e.into());
                    }
                }
            }
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a private staging directory",
            ))
        }
    }

    impl Drop for Stage<'_> {
        fn drop(&mut self) {
            // The trusted/sticky parent protects our private directory entry.
            // Neither cleanup path ever refers to the destination name.
            let _ = unlinkat(&self.dir, "data", AtFlags::empty());
            let _ = unlinkat(self.parent, self.name.as_str(), AtFlags::REMOVEDIR);
        }
    }

    pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
        publish_new(path, mode, |file| file.write_all(bytes))
    }

    pub fn validate_output_path(path: &Path) -> io::Result<()> {
        let leaf = path
            .as_os_str()
            .as_bytes()
            .rsplit(|b| *b == b'/')
            .next()
            .unwrap_or_default();
        if matches!(leaf, b"" | b"." | b"..") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output must name a file",
            ));
        }
        Ok(())
    }

    /// Check the output parent trust policy before binding a receiving socket.
    /// This deliberately permits an existing leaf; the operation owns its own
    /// no-replace or resumable publication policy.
    pub fn preflight_output(path: &Path) -> io::Result<()> {
        validate_output_path(path)?;
        let directory = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = open(directory, DIR, Mode::empty())?;
        let info = fstat(&parent)?;
        if !trusted_owner(info.st_uid, geteuid().as_raw())
            || (info.st_mode & 0o022 != 0 && info.st_mode & 0o1000 == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "output parent requires trusted ownership and protected entries",
            ));
        }
        Ok(())
    }

    fn publish_new(
        path: &Path,
        mode: u32,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<()> {
        publish_with_sync(path, mode, write, |parent| Ok(rustix::fs::fsync(parent)?))
    }

    fn publish_with_sync(
        path: &Path,
        mode: u32,
        write: impl FnOnce(&mut File) -> io::Result<()>,
        sync_parent: impl FnOnce(&OwnedFd) -> io::Result<()>,
    ) -> io::Result<()> {
        if !matches!(mode, 0o600 | 0o644) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported output mode",
            ));
        }
        validate_output_path(path)?;
        let leaf = path
            .as_os_str()
            .as_bytes()
            .rsplit(|b| *b == b'/')
            .next()
            .unwrap_or_default();
        let leaf = OsStr::from_bytes(leaf);
        let directory = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = open(directory, DIR, Mode::empty())?;
        let info = fstat(&parent)?;
        if !trusted_owner(info.st_uid, geteuid().as_raw())
            || (info.st_mode & 0o022 != 0 && info.st_mode & 0o1000 == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "output parent requires trusted ownership and protected entries",
            ));
        }
        let stage = Stage::create(&parent, leaf)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        {
            let mut file = File::from(openat(
                &stage.dir,
                "data",
                flags,
                Mode::from_bits_retain(mode as _),
            )?);
            write(&mut file)?;
            file.sync_all()?;
        }
        // Once visible, the destination must survive every later error.
        linkat(&stage.dir, "data", &parent, leaf, AtFlags::empty())?;
        sync_parent(&parent).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("publication visible; durability unconfirmed: {e}"),
            )
        })
    }
    #[cfg(all(test, target_os = "linux"))]
    mod tests {
        use super::*;
        use std::fs::{self, DirBuilder, Permissions};
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
        use std::path::PathBuf;
        use std::sync::{Barrier, mpsc};
        use std::thread;
        use std::time::Duration;

        struct Temp(PathBuf);

        impl Temp {
            fn new() -> Self {
                let mut random = [0; 16];
                getrandom::fill(&mut random).unwrap();
                let path = std::env::temp_dir()
                    .join(format!("qlp-test-{:032x}", u128::from_be_bytes(random)));
                DirBuilder::new().mode(0o700).create(&path).unwrap();
                Self(path)
            }

            fn entries(&self) -> usize {
                fs::read_dir(&self.0).unwrap().count()
            }
        }

        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn owned_by_effective_uid_or_root() {
            assert!(trusted_owner(12345, 12345));
            assert!(trusted_owner(0, 12345));
            assert!(trusted_owner(0, 0));
            assert!(!trusted_owner(12345, 12346));
            assert!(!trusted_owner(12345, 0));
        }

        #[test]
        fn public_pin_integrity_and_raw_output_spelling() {
            let dir = Temp::new();
            let pin = dir.0.join("pin");
            fs::write(&pin, b"public pin").unwrap();
            for mode in [0o644, 0o600, 0o444] {
                fs::set_permissions(&pin, Permissions::from_mode(mode)).unwrap();
                assert_eq!(read_pin(&pin, 10).unwrap(), b"public pin");
            }
            for mode in [0o664, 0o646, 0o622, 0o777] {
                fs::set_permissions(&pin, Permissions::from_mode(mode)).unwrap();
                assert_eq!(
                    read_pin(&pin, 10).unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
                assert_eq!(read_regular(&pin, 10, false).unwrap(), b"public pin");
            }
            for suffix in ["/", "/.", "/.."] {
                let spelling = format!("{}{suffix}", dir.0.join("absent").display());
                assert_eq!(
                    write_new(Path::new(&spelling), b"no", 0o600)
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            assert_eq!(dir.entries(), 1);
        }

        #[test]
        fn regular_reads_check_type_permissions_and_bounds() {
            let dir = Temp::new();
            let input = dir.0.join("input");
            write_new(&input, b"seed", 0o600).unwrap();
            assert_eq!(read_regular(&input, 4, true).unwrap(), b"seed");
            assert_eq!(
                read_regular(&input, 3, false).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            for mode in [0o640, 0o601, 0o620] {
                fs::set_permissions(&input, Permissions::from_mode(mode)).unwrap();
                assert_eq!(
                    read_regular(&input, 4, true).unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
            }
            assert_eq!(read_regular(&input, 4, false).unwrap(), b"seed");
            let link = dir.0.join("link");
            symlink(&input, &link).unwrap();
            for path in [link.as_path(), dir.0.as_path(), Path::new("/dev/null")] {
                assert!(read_regular(path, 4, false).is_err());
            }
            // Procfs exemplifies a regular file with a zero-size metadata hint.
            assert_eq!(
                read_regular(Path::new("/proc/self/status"), 1, false)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }

        #[test]
        fn fifo_is_rejected_without_a_writer() {
            let dir = Temp::new();
            let fifo = dir.0.join("pipe");
            rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let _ = tx.send(read_regular(&fifo, 4, false));
            });
            assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap().is_err());
        }

        #[test]
        fn preserves_collisions_and_dangling_links() {
            let dir = Temp::new();
            let path = dir.0.join("out");
            write_new(&path, b"complete", 0o600).unwrap();
            assert_eq!(
                write_new(&path, b"no", 0o600).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(fs::read(&path).unwrap(), b"complete");
            fs::remove_file(&path).unwrap();
            symlink("missing", &path).unwrap();
            assert_eq!(
                write_new(&path, b"no", 0o600).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(fs::read_link(&path).unwrap(), Path::new("missing"));
            assert_eq!(dir.entries(), 1);
        }

        #[test]
        fn only_one_concurrent_writer_commits() {
            let dir = Temp::new();
            let dest = dir.0.join("out");
            let barrier = Barrier::new(8);
            let winners = thread::scope(|scope| {
                let mut handles = Vec::new();
                for number in 0..8 {
                    let (dest, barrier) = (&dest, &barrier);
                    handles.push(scope.spawn(move || {
                        let bytes = vec![number; 33_000];
                        barrier.wait();
                        match write_new(dest, &bytes, 0o600) {
                            Ok(()) => Some(bytes),
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => None,
                            Err(e) => panic!("{e}"),
                        }
                    }));
                }
                handles
                    .into_iter()
                    .filter_map(|h| h.join().unwrap())
                    .collect::<Vec<_>>()
            });
            assert_eq!(winners, vec![fs::read(&dest).unwrap()]);
            assert_eq!(dir.entries(), 1);
        }

        #[test]
        fn mode_and_visibility_before_commit() {
            let dir = Temp::new();
            let dest = dir.0.join("out");
            publish_new(&dest, 0o600, |file| {
                file.write_all(b"first")?;
                let stage = fs::read_dir(&dir.0)?.next().unwrap()?.path();
                assert_eq!(fs::metadata(&stage)?.mode() & 0o777, 0o700);
                assert_eq!(file.metadata()?.mode() & 0o777, 0o600);
                assert!(!dest.exists());
                file.write_all(b" last")
            })
            .unwrap();
            assert_eq!(fs::read(&dest).unwrap(), b"first last");
            assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
            let pin = dir.0.join("pin");
            let cmp = dir.0.join("comparison");
            write_new(&pin, b"public", 0o644).unwrap();
            let expected = File::options()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(cmp)
                .unwrap();
            assert_eq!(
                fs::metadata(pin).unwrap().mode(),
                expected.metadata().unwrap().mode()
            );
        }

        #[test]
        fn errors_before_link_preserve_any_other_publication() {
            let dir = Temp::new();
            let dest = dir.0.join("out");
            let failed = publish_new(&dest, 0o600, |file| {
                file.write_all(b"partial")?;
                Err(io::Error::other("injected write failure"))
            });
            assert!(failed.is_err());
            assert_eq!(dir.entries(), 0);
            let failed_sync = publish_new(&dest, 0o600, |file| {
                // Linux rejects fsync on this handle.
                *file = File::open("/dev/null")?;
                Ok(())
            });
            assert!(failed_sync.is_err());
            assert_eq!(dir.entries(), 0);
            let collision = publish_new(&dest, 0o600, |file| {
                file.write_all(b"uncommitted")?;
                fs::write(&dest, b"other writer")
            });
            assert_eq!(collision.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(dest).unwrap(), b"other writer");
            assert_eq!(dir.entries(), 1);
        }

        #[test]
        fn parent_sync_error_preserves_visible_publication() {
            let dir = Temp::new();
            let dest = dir.0.join("out");
            let err = publish_with_sync(
                &dest,
                0o600,
                |file| file.write_all(b"visible"),
                |parent| {
                    assert_eq!(fstat(parent)?.st_ino, fs::metadata(&dir.0)?.ino());
                    assert_eq!(fs::read(&dest)?, b"visible");
                    Err(io::Error::other("injected directory sync error"))
                },
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("publication visible; durability unconfirmed")
            );
            assert_eq!(dir.entries(), 1);
            assert_eq!(
                write_new(&dest, b"second", 0o600).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(fs::read(&dest).unwrap(), b"visible");
        }

        #[test]
        fn trusted_parent_and_anchored_stage_cleanup() {
            let dir = Temp::new();
            let parent = dir.0.join("parent");
            let moved = dir.0.join("moved");
            fs::create_dir(&parent).unwrap();
            let dest = parent.join("out");
            fs::set_permissions(&parent, Permissions::from_mode(0o777)).unwrap();
            assert_eq!(
                write_new(&dest, b"x", 0o600).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            fs::set_permissions(&parent, Permissions::from_mode(0o1777)).unwrap();
            publish_new(&dest, 0o600, |file| {
                fs::rename(&parent, &moved)?;
                fs::create_dir(&parent)?;
                file.write_all(b"accepted")
            })
            .unwrap();
            assert_eq!(fs::read(moved.join("out")).unwrap(), b"accepted");
            assert_eq!(fs::read_dir(&moved).unwrap().count(), 1);
            assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
            let alias = dir.0.join("alias");
            symlink(&parent, &alias).unwrap();
            assert!(write_new(&alias.join("new"), b"x", 0o600).is_err());
        }

        #[test]
        fn cleanup_failure_after_commit_keeps_success() {
            let dir = Temp::new();
            let dest = dir.0.join("out");
            publish_new(&dest, 0o600, |file| {
                let stage = fs::read_dir(&dir.0)?.next().unwrap()?.path();
                // Keep the private stage nonempty to force rmdir to fail.
                fs::write(stage.join("hold"), b"")?;
                file.write_all(b"accepted")
            })
            .unwrap();
            assert_eq!(fs::read(dest).unwrap(), b"accepted");
            assert_eq!(dir.entries(), 2);
        }
    }
}

#[cfg(unix)]
pub use posix::{preflight_output, read_pin, read_regular, validate_output_path, write_new};

#[cfg(not(unix))]
pub fn read_pin(path: &std::path::Path, max: usize) -> std::io::Result<Vec<u8>> {
    read_regular(path, max, false)
}

#[cfg(not(unix))]
pub fn validate_output_path(_: &std::path::Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "CLI files require POSIX descriptor-relative filesystem operations",
    ))
}

#[cfg(not(unix))]
pub fn read_regular(_: &std::path::Path, _: usize, _: bool) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "CLI files require POSIX descriptor-relative filesystem operations",
    ))
}

#[cfg(not(unix))]
pub fn write_new(_: &std::path::Path, _: &[u8], _: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "CLI files require POSIX descriptor-relative filesystem operations",
    ))
}

#[cfg(not(unix))]
pub fn preflight_output(path: &std::path::Path) -> std::io::Result<()> {
    validate_output_path(path)
}
