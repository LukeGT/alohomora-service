//! What a terminal says about a request, the same from sudo's helper and from the `alohomora` command.
//! Each is a part of a sentence.

use crate::root_core::requests::{Ended, Status};

/// Without a terminal.
pub const WAITING: &str = "waiting for approval on your phone, for up to an hour";
pub const DENIED: &str = "denied";
pub const EXPIRED: &str = "expired";
pub const CANCELLED: &str = "cancelled";
/// The new phone ended a pairing, whether its user or the app wanted that (7.2).
pub const CANCELLED_ON_PHONE: &str = "cancelled on the phone";
/// The second check failed (6.6).
pub const CHANGED: &str = "refused, something changed after you were asked";
/// Nobody was asked, because a change while the phone waits could not be noticed.
pub const NOT_CHECKABLE: &str = "refused, what this would run cannot be checked";
pub const TOO_WEAK: &str = "refused, the new password is too weak";
pub const TOO_MANY: &str = "too many requests";
pub const NOT_ASKED: &str = "could not ask your phone";
pub const PASSWORD_NOT_CHECKED: &str = "the backup password could not be checked";

/// How far a request is that waits.
pub fn status(status: Status) -> &'static str {
    match status {
        Status::Asking => "asking your phone",
        Status::Sent => "sent to your phone",
        Status::Reached => "reached your phone",
        Status::NotificationsOff => "waits in the app, without a notification",
        Status::NotReached => "phone not reached yet, open the app",
        Status::PushLimit => "push limit reached, open the app",
        Status::OutdatedKey => "this phone has to be paired again",
    }
}

/// Why a request ended without an approval.
pub fn ended(ended: &Ended) -> &'static str {
    match ended {
        Ended::Denied => DENIED,
        Ended::Expired => EXPIRED,
        Ended::Refused => CHANGED,
        // An approval of something else than what was asked is none.
        Ended::Cancelled | Ended::Interrupted | Ended::Approved(_) | Ended::ToStore(..) => {
            CANCELLED
        }
    }
}
