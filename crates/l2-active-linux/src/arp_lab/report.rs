//! Public result of one isolated ARP redirection self-test

/// Evidence obtained from the fixed authenticated trial
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArpLabEvidence {
    /// The observer's authenticated datagram reached the conflict role
    RedirectionObserved,
    /// The subject received the datagram while complete capture saw no redirect
    NoRedirectionObserved,
    /// The controls or observation quality could not support either conclusion
    Incomplete,
}

impl ArpLabEvidence {
    /// Return the stable report spelling
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RedirectionObserved => "redirection_observed",
            Self::NoRedirectionObserved => "no_redirection_observed",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Independent completion state for a safety-critical lab phase
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArpLabCompletion {
    /// The phase was not attempted
    NotStarted,
    /// The expected final state was observed
    Confirmed,
    /// The phase may have been attempted and its final state was not proven
    Unconfirmed,
}

impl ArpLabCompletion {
    /// Return the stable report spelling
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Confirmed => "confirmed",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

/// Evidence, ARP restoration, and topology cleanup reported independently
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpLabReport {
    evidence: ArpLabEvidence,
    restoration: ArpLabCompletion,
    topology_cleanup: ArpLabCompletion,
}

impl ArpLabReport {
    pub(crate) const fn new(
        evidence: ArpLabEvidence,
        restoration: ArpLabCompletion,
        topology_cleanup: ArpLabCompletion,
    ) -> Self {
        Self {
            evidence,
            restoration,
            topology_cleanup,
        }
    }

    pub(crate) const fn unconfirmed() -> Self {
        Self::incomplete(ArpLabCompletion::Unconfirmed)
    }

    pub(crate) const fn not_started() -> Self {
        Self::incomplete(ArpLabCompletion::NotStarted)
    }

    const fn incomplete(completion: ArpLabCompletion) -> Self {
        Self::new(ArpLabEvidence::Incomplete, completion, completion)
    }

    /// Return the authenticated trial conclusion
    #[must_use]
    pub const fn evidence(self) -> ArpLabEvidence {
        self.evidence
    }

    /// Return whether the subject's ARP ownership was restored
    #[must_use]
    pub const fn restoration(self) -> ArpLabCompletion {
        self.restoration
    }

    /// Return whether the private topology cleanup was confirmed
    #[must_use]
    pub const fn topology_cleanup(self) -> ArpLabCompletion {
        self.topology_cleanup
    }
}
