//! What the go-between of the programs and the root core say to each other (6.16), over a Unix socket
//! that only the user of those programs can reach ([`crate::local_socket`]).
//!
//! Each question has a connection of its own, and **closing it cancels what was asked**. The socket
//! belongs to systemd, so what is asked while the core is restarted waits in it for the next one.
//!
//! | First | Then |
//! | --- | --- |
//! | [`Question::Collections`], [`Question::Find`], [`Question::Item`] | The answer at once. Nobody is asked |
//! | [`Question::Ask`] | [`Answer::Keep`], perhaps again, until a phone has answered. Then [`Answer::Approved`], or [`Answer::Done`] if there was nothing to ask |
//! | After [`Answer::Approved`]: one [`Use`] within [`GRANT`] | [`Answer::Secrets`], [`Answer::Written`] or [`Answer::Done`] |
//! | [`Question::Withdraw`] | Nothing |
//!
//! **An approval alone changes nothing.** Whoever asked may have been told in the meantime that it failed, so
//! only the go-between knows whether it still counts.
//!
//! Instead of any answer there can be [`Answer::No`]. **If the connection ends without an answer, the
//! core has ended and not the request.**

use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, Serialize};

pub use crate::local_socket::Token;
use crate::root_core::{
    ids::{CollectionId, ItemId},
    processes::Disguise,
};

pub const PATH: &str = "/run/alohomora-programs.sock";

/// What programs store in if they name no collection.
pub const DEFAULT_ALIAS: &str = "default";

/// How long an approval that nobody uses is kept. It only has to cover the call that a program makes
/// right after it was told.
pub const GRANT: Duration = Duration::from_secs(10);

/// A question, with all labels and attributes. A phone gets no larger request either.
pub const MOST_QUESTION_BYTES: usize = 256 * 1024;
/// An answer, which may be the list of all items.
pub const MOST_ANSWER_BYTES: usize = 64 * 1024 * 1024;
/// The secrets of one read or write together.
pub const MOST_SECRET_BYTES: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Question {
    /// [`Answer::Collections`]
    Collections,
    /// The items with all of these attributes. [`Answer::Items`]
    Find {
        attributes: BTreeMap<String, String>,
        within: Option<CollectionId>,
    },
    /// [`Answer::Items`] with this one.
    Item(ItemId),
    /// A pidfd of the program that asks comes with it. Without it, it is only known by its number.
    Ask {
        wanted: Wanted,
        /// What the core cannot see itself. It is what the go-between says, and no more.
        disguises: Vec<Disguise>,
        /// If a core that has ended was asked the same.
        token: Option<Token>,
    },
    /// The program has gone while there was no core.
    Withdraw(Token),
}

/// A collection, or an item in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub collection: CollectionId,
    pub item: Option<ItemId>,
}

/// What a collection is called on the phone and to programs if its own label cannot be read.
pub fn unreadable_label(id: &CollectionId) -> String {
    format!("Unreadable collection {id}")
}

impl Target {
    /// Whether an approval for this is also one for the other.
    pub fn covers(&self, other: &Self) -> bool {
        self.collection == other.collection && (self.item.is_none() || self.item == other.item)
    }
}

/// What needs an approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Wanted {
    /// To read them, or to write one in them.
    Unlock(Vec<Target>),
    Write(Write),
    /// What is `None` stays as it is.
    Change {
        item: Target,
        label: Option<String>,
        attributes: Option<BTreeMap<String, String>>,
    },
    Delete(Target),
    CreateCollection {
        label: String,
    },
    RenameCollection {
        collection: CollectionId,
        label: String,
    },
}

/// A secret to store. Its value comes with the [`Use`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Write {
    /// A new item, or another value for one with these attributes if `replace` says so and there is one.
    Create {
        collection: CollectionId,
        label: Option<String>,
        attributes: BTreeMap<String, String>,
        item_type: Option<String>,
        replace: bool,
    },
    /// Another value for an item.
    Replace(Target),
}

/// What an approval is used for, once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Use {
    Read(Vec<Target>),
    /// That many bytes follow the line.
    Write {
        write: Write,
        length: usize,
    },
    /// Everything else, as it was asked.
    CarryOut,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    Collections {
        readable: Vec<Collection>,
        /// Some are there of which nobody can tell the label or the aliases.
        unreadable: Vec<CollectionId>,
    },
    Items(Vec<Item>),
    /// Keep this instead of the one before.
    Keep(Token),
    Approved,
    /// The secrets in the order in which they were asked for, each this long. They follow the line.
    Secrets(Vec<usize>),
    Written {
        item: Target,
        /// Not if it took the place of another value.
        is_new: bool,
    },
    /// Everything else, with the new collection if it made one.
    Done(Option<CollectionId>),
    No(Refusal),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    pub id: CollectionId,
    pub label: String,
    pub aliases: Vec<String>,
    /// In milliseconds since 1970.
    pub created: u64,
    pub modified: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub id: ItemId,
    pub collection: CollectionId,
    pub label: Option<String>,
    pub attributes: BTreeMap<String, String>,
    pub item_type: Option<String>,
    pub created: u64,
    pub modified: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// It is certain that there is no such thing.
    NotFound,
    /// Alohomora has no device yet that could approve anything.
    NotSetUp,
    /// By the user, or because the user has blocked requests, or because nobody answered. Why, for the user.
    NotApproved(String),
    /// Anything else. **It never means that something is not there.**
    Failed(String),
}
