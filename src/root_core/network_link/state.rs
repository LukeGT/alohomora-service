use std::collections::BTreeMap;

use tokio::time::Instant;

use super::{LinkError, NoNetwork, PhoneConnection};
use crate::boundary::{ConnectionId, PhonePin, WakeId, MAX_PHONES, WAKE_TIMEOUT};

/// What the core has to remember about one connection to the network process, for as long as it
/// lasts.
///
/// This is the only record of either thing, and the core cannot ask for them: the other side may lie.
///
/// - **Phones** that it says are connected. They give each number one pin for good, and let nothing
///   through from a connection that the core has closed.
/// - **Wakes** without an answer, with their deadlines. They are how the core notices a network
///   process that is connected but does nothing.
#[derive(Debug)]
pub struct LinkState {
    phones: BTreeMap<ConnectionId, PhonePin>,
    newest: Option<ConnectionId>,
    /// `None` once the connection has ended.
    wakes: Option<BTreeMap<WakeId, Instant>>,
}

impl Default for LinkState {
    fn default() -> Self {
        Self {
            phones: BTreeMap::new(),
            newest: None,
            wakes: Some(BTreeMap::new()),
        }
    }
}

impl LinkState {
    pub fn connect(&mut self, connection: ConnectionId, pin: PhonePin) -> Result<(), LinkError> {
        if self.newest.is_some_and(|newest| connection <= newest) {
            return Err(LinkError::ReusedConnection);
        }
        if self.phones.len() >= MAX_PHONES {
            return Err(LinkError::TooManyConnections);
        }
        self.newest = Some(connection);
        self.phones.insert(connection, pin);
        Ok(())
    }

    pub fn phones(&self) -> Vec<PhoneConnection> {
        self.phones
            .iter()
            .map(|(&id, &pin)| PhoneConnection { id, pin })
            .collect()
    }

    /// `None` if the connection has ended. Its last messages can still arrive after the core closed
    /// it, so that is not an error.
    pub fn find(&self, connection: ConnectionId) -> Result<Option<PhonePin>, LinkError> {
        if self.newest.is_none_or(|newest| connection > newest) {
            return Err(LinkError::UnknownConnection);
        }
        Ok(self.phones.get(&connection).copied())
    }

    /// The pin, if the connection was still open.
    pub fn end(&mut self, connection: ConnectionId) -> Result<Option<PhonePin>, LinkError> {
        self.find(connection)?;
        Ok(self.phones.remove(&connection))
    }

    pub fn wake(&mut self, wake: WakeId, now: Instant) -> Result<(), NoNetwork> {
        let wakes = self.wakes.as_mut().ok_or(NoNetwork)?;
        wakes.insert(wake, now + WAKE_TIMEOUT);
        Ok(())
    }

    pub fn wake_answered(&mut self, wake: WakeId) -> Result<(), LinkError> {
        self.wakes
            .as_mut()
            .and_then(|wakes| wakes.remove(&wake))
            .map(drop)
            .ok_or(LinkError::UnknownWake)
    }

    /// When the first answer to a wake is overdue.
    pub fn first_deadline(&self) -> Option<Instant> {
        self.wakes.iter().flat_map(BTreeMap::values).min().copied()
    }

    /// Ends the state: no phone is connected any more. Returns the wakes that nobody will answer.
    pub fn close(&mut self) -> Vec<WakeId> {
        self.phones.clear();
        self.wakes
            .take()
            .into_iter()
            .flatten()
            .map(|(wake, _)| wake)
            .collect()
    }
}
