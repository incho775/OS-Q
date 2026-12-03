//! The few libc calls std does not expose. Linux only.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::RawFd;
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SIGKILL: c_int = 9;
pub const SIGTERM: c_int = 15;
const SOL_SOCKET: c_int = 1;
const SO_TYPE: c_int = 3;
const SO_PEERCRED: c_int = 17;
const SOCK_STREAM: c_int = 1;
const POLLIN: i16 = 1;
const SYS_CLOSE_RANGE: std::os::raw::c_long = 436;
const CLOSE_RANGE_CLOEXEC: u32 = 4;
pub const O_NONBLOCK: i32 = 0o4000;

// O_NOFOLLOW is one of the few open(2) flags whose value differs by architecture.
#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: i32 = 0o100000;
#[cfg(target_arch = "x86_64")]
pub const O_NOFOLLOW: i32 = 0o400000;

#[repr(C)]
struct Passwd {
    name: *const c_char,
    passwd: *const c_char,
    uid: u32,
    gid: u32,
    gecos: *const c_char,
    dir: *const c_char,
    shell: *const c_char,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getpwuid_r(uid: u32, entry: *mut Passwd, buffer: *mut c_char, length: usize, result: *mut *mut Passwd) -> c_int;
    fn getpwnam_r(
        name: *const c_char, entry: *mut Passwd, buffer: *mut c_char, length: usize, result: *mut *mut Passwd,
    ) -> c_int;
    fn kill(pid: i32, signal: c_int) -> c_int;
    fn setsid() -> c_int;
    fn syscall(number: std::os::raw::c_long, ...) -> std::os::raw::c_long;
    fn poll(fds: *mut PollFd, count: c_ulong, timeout: c_int) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, length: *mut u32) -> c_int;
}

pub fn uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { getuid() }
}

pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { geteuid() }
}

pub struct Account {
    pub name: String,
    pub uid: u32,
    pub home: PathBuf,
}

fn account(lookup: impl Fn(*mut Passwd, *mut c_char, usize, *mut *mut Passwd) -> c_int) -> Option<Account> {
    let mut buffer = vec![0 as c_char; 65536];
    let mut entry = std::mem::MaybeUninit::<Passwd>::uninit();
    let mut result: *mut Passwd = std::ptr::null_mut();
    if lookup(entry.as_mut_ptr(), buffer.as_mut_ptr(), buffer.len(), &mut result) != 0 || result.is_null() {
        return None;
    }
    // SAFETY: a non-null result means libc filled `entry` with pointers into `buffer`,
    // which is still alive; the strings are copied out before either is dropped.
    unsafe {
        let entry = &*result;
        Some(Account {
            name: CStr::from_ptr(entry.name).to_str().ok()?.to_string(),
            uid: entry.uid,
            home: PathBuf::from(CStr::from_ptr(entry.dir).to_str().ok()?),
        })
    }
}

pub fn account_by_uid(uid: u32) -> Option<Account> {
    // SAFETY: every pointer is valid for the stated length for the duration of the call.
    account(|entry, buffer, length, result| unsafe { getpwuid_r(uid, entry, buffer, length, result) })
}

pub fn account_by_name(name: &str) -> Option<Account> {
    let name = CString::new(name).ok()?;
    // SAFETY: `name` is NUL-terminated and outlives the call; the rest as above.
    account(|entry, buffer, length, result| unsafe { getpwnam_r(name.as_ptr(), entry, buffer, length, result) })
}

/// Signal a whole process group. `Ok(false)` means the group no longer exists.
pub fn kill_group(group: u32, signal: c_int) -> io::Result<bool> {
    let group = i32::try_from(group).ok().filter(|group| *group > 1).ok_or(io::ErrorKind::InvalidInput)?;
    // SAFETY: kill only takes integers; a negative pid addresses the process group.
    if unsafe { kill(-group, signal) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(3) {
        return Ok(false);
    }
    Err(error)
}

/// For `Command::pre_exec`: make the child a session and process-group leader,
/// and let it inherit no descriptor beyond stdin, stdout, and stderr.
pub fn new_session() -> io::Result<()> {
    // SAFETY: setsid and close_range are async-signal-safe and take only integers.
    // Descriptors are marked close-on-exec rather than closed, so the pipe std
    // uses to report an exec failure keeps working.
    unsafe {
        if setsid() == -1 || syscall(SYS_CLOSE_RANGE, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Wait until any descriptor is readable or closed. Returns one flag per descriptor.
pub fn poll_readable(fds: &[RawFd], timeout: Duration) -> io::Result<Vec<bool>> {
    let mut entries: Vec<PollFd> = fds.iter().map(|fd| PollFd { fd: *fd, events: POLLIN, revents: 0 }).collect();
    let milliseconds = timeout.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: `entries` is a valid array of `entries.len()` pollfd structures.
    let ready = unsafe { poll(entries.as_mut_ptr(), entries.len() as c_ulong, milliseconds) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(vec![false; fds.len()]);
        }
        return Err(error);
    }
    Ok(entries.iter().map(|entry| entry.revents != 0).collect())
}

fn socket_option<T>(fd: RawFd, name: c_int) -> io::Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut length = std::mem::size_of::<T>() as u32;
    // SAFETY: `value` is writable for `length` bytes and `length` is a valid in/out pointer.
    let status = unsafe { getsockopt(fd, SOL_SOCKET, name, value.as_mut_ptr().cast(), &mut length) };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<T>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the kernel wrote exactly `size_of::<T>()` bytes of plain integers.
    Ok(unsafe { value.assume_init() })
}

/// Kernel-verified uid of the process on the other end of a Unix socket (SO_PEERCRED).
pub fn peer_uid(fd: RawFd) -> io::Result<u32> {
    socket_option::<Ucred>(fd, SO_PEERCRED).map(|credentials| credentials.uid)
}

pub fn is_stream_socket(fd: RawFd) -> bool {
    matches!(socket_option::<c_int>(fd, SO_TYPE), Ok(SOCK_STREAM))
}

/// A child that several threads may wait on or signal.
pub struct Process {
    pub pid: u32,
    child: Mutex<Child>,
}

impl Process {
    pub fn new(child: Child) -> Process {
        Process { pid: child.id(), child: Mutex::new(child) }
    }

    pub fn try_wait(&self) -> Option<ExitStatus> {
        self.child.lock().unwrap().try_wait().ok().flatten()
    }

    pub fn wait_timeout(&self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_wait() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Kill only the child itself, then reap it.
    pub fn kill(&self) {
        let mut child = self.child.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }
}

pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    use std::io::Read;
    let mut bytes = [0u8; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Random (version 4) UUID in lowercase canonical form.
pub fn uuid4() -> io::Result<String> {
    let mut bytes = random_bytes::<16>()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn peer_credentials_and_accounts_come_from_the_kernel() {
        let (left, right) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(left.as_raw_fd()).unwrap(), uid());
        assert!(is_stream_socket(right.as_raw_fd()));
        let account = account_by_uid(uid()).unwrap();
        assert_eq!(account.uid, uid());
        assert_eq!(account_by_name(&account.name).unwrap().uid, uid());
        assert!(account_by_name("osq-no-such-account").is_none());
    }

    #[test]
    fn uuids_are_canonical_version_four() {
        let first = uuid4().unwrap();
        assert!(crate::policy::is_uuid(&first), "{first}");
        assert_eq!(&first[14..15], "4");
        assert!(matches!(&first[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(first, uuid4().unwrap());
    }
}
