use std::collections::BTreeMap;

use super::LinkError;
use crate::boundary::{ConnectionId, PhonePin};

/// The most connections of phones at one time.
pub const MAX_CONNECTIONS: usize = 16;

/// Which phones the network process says are connected.
///
/// It lives as long as one connection to that process, and exists because the core cannot ask: it
/// gives each number one pin for good, and lets nothing through from a connection that the core has
/// closed.
#[derive(Debug, Default)]
pub struct OpenPhonesState {
    open: BTreeMap<ConnectionId, PhonePin>,
    newest: Option<ConnectionId>,
}

impl OpenPhonesState {
    pub fn connect(&mut self, connection: ConnectionId, pin: PhonePin) -> Result<(), LinkError> {
        if self.newest.is_some_and(|newest| connection <= newest) {
            return Err(LinkError::ReusedConnection);
        }
        if self.open.len() >= MAX_CONNECTIONS {
            return Err(LinkError::TooManyConnections);
        }
        self.newest = Some(connection);
        self.open.insert(connection, pin);
        Ok(())
    }

    /// `None` if the connection has ended. Its last messages can still arrive after the core closed
    /// it, so that is not an error.
    pub fn find(&self, connection: ConnectionId) -> Result<Option<PhonePin>, LinkError> {
        if self.newest.is_none_or(|newest| connection > newest) {
            return Err(LinkError::UnknownConnection);
        }
        Ok(self.open.get(&connection).copied())
    }

    /// The pin, if the connection was still open.
    pub fn end(&mut self, connection: ConnectionId) -> Result<Option<PhonePin>, LinkError> {
        self.find(connection)?;
        Ok(self.open.remove(&connection))
    }
}
