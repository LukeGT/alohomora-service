//! Users and groups, by name or by number as sudo takes them (`#1000`).

use std::ffi::{CStr, CString};

#[derive(Clone)]
pub struct Account {
    pub name: String,
    pub group: u32,
    pub shell: Vec<u8>,
    pub home: Vec<u8>,
}

/// As much as any entry should need.
const BUFFER: usize = 64 * 1024;
/// As many as Linux allows.
const MOST_GROUPS: usize = 65_536;

/// Calls one of the C library's functions that fill in an entry, and reads the entry.
fn look_up<E, R>(
    call: impl FnOnce(*mut E, *mut libc::c_char, usize, *mut *mut E) -> libc::c_int,
    read: impl FnOnce(&E) -> R,
) -> Option<R> {
    let mut entry = std::mem::MaybeUninit::<E>::uninit();
    let mut buffer = vec![0; BUFFER];
    let mut found = std::ptr::null_mut();
    let error = call(
        entry.as_mut_ptr(),
        buffer.as_mut_ptr(),
        buffer.len(),
        &mut found,
    );
    if error != 0 || found.is_null() {
        return None;
    }
    // SAFETY: the function said that it has filled in `entry`, whose texts are in `buffer`.
    Some(read(unsafe { &*found }))
}

/// # Safety
/// It has to be a text that ends with a zero.
unsafe fn bytes(text: *const libc::c_char) -> Vec<u8> {
    CStr::from_ptr(text).to_bytes().to_vec()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn account(entry: &libc::passwd) -> Account {
    // SAFETY: these are texts of an entry that was filled in.
    unsafe {
        Account {
            name: lossy(&bytes(entry.pw_name)),
            group: entry.pw_gid,
            shell: bytes(entry.pw_shell),
            home: bytes(entry.pw_dir),
        }
    }
}

impl Account {
    pub fn with_uid(uid: u32) -> Option<Self> {
        // SAFETY: the pointers are those that `look_up` made for this.
        let call = |entry, buffer, length, found| unsafe {
            libc::getpwuid_r(uid, entry, buffer, length, found)
        };
        look_up(call, account)
    }

    /// `name` is a name, or `#` and a number.
    pub fn named(name: &str) -> Option<Self> {
        if let Some(uid) = name.strip_prefix('#') {
            return Self::with_uid(uid.parse().ok()?);
        }
        let name = CString::new(name).ok()?;
        // SAFETY: as above, and `name` lives until it returns.
        let call = |entry, buffer, length, found| unsafe {
            libc::getpwnam_r(name.as_ptr(), entry, buffer, length, found)
        };
        look_up(call, account)
    }
}

impl Account {
    /// The numbers of all its groups, by the system's list. `None` if there are more than anybody has.
    pub fn groups(&self) -> Option<Vec<u32>> {
        let name = CString::new(self.name.as_str()).ok()?;
        let mut groups = vec![0; MOST_GROUPS];
        let mut length = libc::c_int::try_from(groups.len()).ok()?;
        // SAFETY: there is room for as many groups as `length` says, and `name` lives until it returns.
        let found = unsafe {
            libc::getgrouplist(name.as_ptr(), self.group, groups.as_mut_ptr(), &mut length)
        };
        groups.truncate(usize::try_from(length).ok()?);
        (found >= 0).then_some(groups)
    }
}

pub fn gid_of(group: &str) -> Option<u32> {
    let name = CString::new(group).ok()?;
    // SAFETY: as in `Account::named`.
    let call = |entry, buffer, length, found| unsafe {
        libc::getgrnam_r(name.as_ptr(), entry, buffer, length, found)
    };
    look_up(call, |entry: &libc::group| entry.gr_gid)
}

/// `group` is a name, which stays as it is, or `#` and a number.
pub fn group_named(group: &str) -> Option<String> {
    match group.strip_prefix('#') {
        Some(gid) => group_with_gid(gid.parse().ok()?),
        None => Some(group.to_owned()),
    }
}

pub fn group_with_gid(gid: u32) -> Option<String> {
    // SAFETY: the pointers are those that `look_up` made for this.
    let call = |entry, buffer, length, found| unsafe {
        libc::getgrgid_r(gid, entry, buffer, length, found)
    };
    // SAFETY: the name is a text of an entry that was filled in.
    look_up(call, |entry: &libc::group| {
        lossy(&unsafe { bytes(entry.gr_name) })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_found_by_name_and_number() {
        for name in ["root", "#0"] {
            let root = Account::named(name).unwrap();
            assert_eq!((root.name.as_str(), root.group), ("root", 0));
            assert!(root.shell.starts_with(b"/"));
        }
        assert!(Account::named("#").is_none());
        assert!(Account::named("no such user").is_none());
        assert_eq!(group_named("#0").as_deref(), Some("root"));
        assert_eq!(group_named("adm").as_deref(), Some("adm"));
        assert!(Account::named("root")
            .unwrap()
            .groups()
            .unwrap()
            .contains(&0));
        assert_eq!((gid_of("root"), gid_of("no such group")), (Some(0), None));
    }
}
