//! Runtime-wide, nonwaiting ownership of temporary HTTP body allocations.
use bytes::Bytes;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

pub(crate) const MAX_BODY: usize = 256 * 1024;
pub(crate) const WORKSPACE: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct Budget(Arc<Inner>);
struct Inner {
    used: AtomicUsize,
    limit: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self(Arc::new(Inner {
            used: AtomicUsize::new(0),
            limit: WORKSPACE,
        }))
    }
}

impl Budget {
    /// Identity of the actual shared ledger, independent of its current charge.
    pub(super) fn same_ledger(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn reserve(&self, bytes: usize) -> Option<Reservation> {
        let previous = match self
            .0
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= self.0.limit)
            }) {
            Ok(previous) => previous,
            Err(_) => {
                super::diagnostics::increment(super::diagnostics::Counter::BodyReserveRejected);
                return None;
            }
        };
        super::diagnostics::body_reserved(bytes, previous + bytes);
        Some(Reservation {
            budget: self.clone(),
            bytes,
        })
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.0.used.load(Ordering::Acquire)
    }
}

pub(crate) struct Reservation {
    budget: Budget,
    bytes: usize,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.0.used.fetch_sub(self.bytes, Ordering::AcqRel);
        super::diagnostics::body_released(self.bytes);
    }
}

#[cfg(test)]
impl Reservation {
    /// Join reservations from one ledger without changing its admitted total.
    /// Failure preserves the additional owner; no amount is silently refunded.
    #[cfg(feature = "inbound-http")]
    pub(crate) fn merge(&mut self, mut additional: Self) -> Result<(), Self> {
        if !Arc::ptr_eq(&self.budget.0, &additional.budget.0) {
            return Err(additional);
        }
        let Some(bytes) = self.bytes.checked_add(additional.bytes) else {
            return Err(additional);
        };
        self.bytes = bytes;
        additional.bytes = 0;
        Ok(())
    }

    #[cfg(feature = "inbound-http")]
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    pub(crate) fn covers(&self, output: &BudgetedBytes, bytes: usize) -> bool {
        self.bytes >= bytes && Arc::ptr_eq(&self.budget.0, &output._reservation.budget.0)
    }

    /// Divide an already admitted reservation without changing the shared total.
    pub(crate) fn split(&mut self, bytes: usize) -> Option<Self> {
        if bytes > self.bytes {
            return None;
        }
        self.bytes -= bytes;
        Some(Self {
            budget: self.budget.clone(),
            bytes,
        })
    }
}

/// A fixed-capacity allocation. Its reservation follows every Bytes slice and
/// is released only when the last sender/driver has dropped the actual owner.
pub(crate) struct BudgetedBytes {
    // Fields drop in declaration order. The real backing owner must finish its
    // destruction (including an anonymous map's unmap Drop) before refunding.
    bytes: Backing,
    _reservation: Reservation,
}

enum Backing {
    Vector(Vec<u8>),
    #[cfg(all(unix, feature = "inbound-http"))]
    Mapped(MappedOutput),
}

#[cfg(all(unix, feature = "inbound-http"))]
const MAPPED_FIXED_OUTPUT_MINIMUM: usize = 64 * 1024;

#[cfg(all(unix, feature = "inbound-http"))]
struct MappedOutput {
    bytes: memmap2::MmapMut,
    length: usize,
    // Test-only observation runs after the real mapping destructor, before
    // BudgetedBytes refunds. It does not assert OS unmap success or RSS.
    #[cfg(test)]
    after_unmap: Option<MappedDropWitness>,
}

#[cfg(all(test, unix, feature = "inbound-http"))]
struct MappedDropWitness {
    budget: Budget,
    observed_used: Arc<AtomicUsize>,
}

#[cfg(all(test, unix, feature = "inbound-http"))]
impl Drop for MappedDropWitness {
    fn drop(&mut self) {
        self.observed_used
            .store(self.budget.used(), Ordering::Release);
    }
}

impl Backing {
    fn capacity(&self) -> usize {
        match self {
            Self::Vector(bytes) => bytes.capacity(),
            #[cfg(all(unix, feature = "inbound-http"))]
            Self::Mapped(mapped) => mapped.bytes.len(),
        }
    }
}

impl AsRef<[u8]> for Backing {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Vector(bytes) => bytes,
            #[cfg(all(unix, feature = "inbound-http"))]
            Self::Mapped(mapped) => &mapped.bytes[..mapped.length],
        }
    }
}

impl BudgetedBytes {
    /// The allocation's actual ledger; borrowing this handle does not refund it.
    pub(crate) fn budget(&self) -> &Budget {
        &self._reservation.budget
    }

    #[cfg(test)]
    pub(crate) fn empty(budget: &Budget) -> Self {
        Self {
            bytes: Backing::Vector(Vec::new()),
            _reservation: Reservation {
                budget: budget.clone(),
                bytes: 0,
            },
        }
    }
    pub(crate) fn allocation_cost(capacity: usize) -> Option<usize> {
        capacity.checked_add(std::mem::size_of::<Self>())
    }

    pub(crate) fn new(budget: &Budget, capacity: usize) -> Option<Self> {
        let bytes = Self::allocation_cost(capacity)?;
        let reservation = budget.reserve(bytes)?;
        Self::from_reserved(reservation, capacity)
    }

    /// All known shared entities keep original one-shot admission/capacity.
    /// Apple may map them, also with native body plus metadata-only scripts.
    /// Unknown lengths use Vec backing, with the collector enforcing its sentinel.
    pub(crate) fn new_shared_collector(
        budget: &Budget,
        capacity: usize,
        known_length: bool,
    ) -> Option<Self> {
        let reservation = budget.reserve(Self::allocation_cost(capacity)?)?;
        if cfg!(target_vendor = "apple") && known_length && capacity <= MAX_BODY {
            Self::from_reserved_fixed_capacity(reservation, capacity)
        } else {
            Self::from_reserved(reservation, capacity)
        }
    }

    pub(crate) fn from_reserved(reservation: Reservation, capacity: usize) -> Option<Self> {
        if reservation.bytes != Self::allocation_cost(capacity)? {
            return None;
        }
        Some(Self {
            bytes: Backing::Vector(Self::allocate_vector(capacity)?),
            _reservation: reservation,
        })
    }

    fn allocate_vector(capacity: usize) -> Option<Vec<u8>> {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(capacity).ok()?;
        // Vec's allocation policy is allowed to return more than requested.
        // Never silently retain an unreserved capacity.
        if buffer.capacity() > capacity {
            return None;
        }
        Some(buffer)
    }

    #[cfg(test)]
    pub(crate) fn new_fixed_output(budget: &Budget, capacity: usize) -> Option<Self> {
        if capacity > MAX_BODY {
            return None;
        }
        let reservation = budget.reserve(Self::allocation_cost(capacity)?)?;
        Self::from_reserved_fixed_capacity(reservation, capacity)
    }

    // Physical fixed-capacity byte backing only: this does not initialize an
    // output, infer a body length, or create another workspace reservation.
    fn from_reserved_fixed_capacity(reservation: Reservation, capacity: usize) -> Option<Self> {
        if capacity > MAX_BODY {
            return None;
        }
        #[cfg(all(unix, feature = "inbound-http"))]
        {
            Self::from_reserved_fixed_output_with(
                reservation,
                capacity,
                memmap2::MmapMut::map_anon,
                Self::allocate_vector,
            )
        }
        #[cfg(not(all(unix, feature = "inbound-http")))]
        {
            Self::from_reserved(reservation, capacity)
        }
    }

    #[cfg(all(unix, feature = "inbound-http"))]
    fn from_reserved_fixed_output_with(
        reservation: Reservation,
        capacity: usize,
        map: impl FnOnce(usize) -> io::Result<memmap2::MmapMut>,
        vector: impl FnOnce(usize) -> Option<Vec<u8>>,
    ) -> Option<Self> {
        if capacity > MAX_BODY || reservation.bytes != Self::allocation_cost(capacity)? {
            return None;
        }
        let mapping = if capacity >= MAPPED_FIXED_OUTPUT_MINIMUM {
            map(capacity).ok().filter(|bytes| bytes.len() == capacity)
        } else {
            None
        };
        let bytes = if let Some(bytes) = mapping {
            Backing::Mapped(MappedOutput {
                bytes,
                length: 0,
                #[cfg(test)]
                after_unmap: None,
            })
        } else {
            // Mapping failure does not consume or reacquire the reservation.
            // Only one successful backing allocation is ever retained.
            let bytes = vector(capacity)?;
            if !bytes.is_empty() || bytes.capacity() != capacity {
                return None;
            }
            Backing::Vector(bytes)
        };
        Some(Self {
            bytes,
            _reservation: reservation,
        })
    }

    #[cfg(test)]
    pub(crate) fn is_mapped_for_test(&self) -> bool {
        #[cfg(all(unix, feature = "inbound-http"))]
        {
            matches!(self.bytes, Backing::Mapped(_))
        }
        #[cfg(not(all(unix, feature = "inbound-http")))]
        {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn copy(budget: &Budget, value: &[u8]) -> Option<Self> {
        let mut result = Self::new(budget, value.len())?;
        result.extend(value).ok()?;
        Some(result)
    }

    pub(crate) fn extend(&mut self, value: &[u8]) -> io::Result<()> {
        if value.len() > self.remaining() {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "HTTP body workspace exceeded",
            ));
        }
        match &mut self.bytes {
            Backing::Vector(bytes) => bytes.extend_from_slice(value),
            #[cfg(all(unix, feature = "inbound-http"))]
            Backing::Mapped(mapped) => {
                let end = mapped.length + value.len();
                mapped.bytes[mapped.length..end].copy_from_slice(value);
                mapped.length = end;
            }
        }
        Ok(())
    }

    pub(crate) fn remaining(&self) -> usize {
        self.bytes.capacity() - self.bytes.as_ref().len()
    }

    pub(crate) fn into_bytes(self) -> Bytes {
        Bytes::from_owner(self)
    }
}

impl AsRef<[u8]> for BudgetedBytes {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}
impl io::Write for BudgetedBytes {
    fn write(&mut self, value: &[u8]) -> io::Result<usize> {
        self.extend(value)?;
        Ok(value.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_identity_tracks_the_owner_not_equal_limits_or_charges() {
        let left = Budget::default();
        let right = Budget::default();
        let left_alias = left.clone();
        let bytes = BudgetedBytes::copy(&left, b"same").unwrap();
        let other = BudgetedBytes::copy(&right, b"same").unwrap();
        assert_eq!(left.used(), right.used());
        assert!(bytes.budget().same_ledger(&left_alias));
        assert!(!bytes.budget().same_ledger(other.budget()));
        let cost = left.used();
        let wire = bytes.into_bytes();
        let slice = wire.slice(1..2);
        drop(wire);
        assert_eq!(left.used(), cost);
        drop(slice);
        // The ledger alias itself owns no payload reservation.
        assert_eq!(left.used(), 0);
        drop(other);
        assert_eq!(right.used(), 0);
        drop(left_alias);
    }

    #[cfg(feature = "inbound-http")]
    #[test]
    fn reservation_split_and_covers_preserve_exact_ledger_accounting() {
        let budget = Budget::default();
        let output = BudgetedBytes::new(&budget, 64).unwrap();
        let output_cost = budget.used();
        let mut extra = budget.reserve(256).unwrap();
        assert_eq!(budget.used(), output_cost + 256);
        assert!(extra.covers(&output, 256));
        assert!(!extra.covers(&output, 257));
        let other = BudgetedBytes::empty(&Budget::default());
        assert!(!extra.covers(&other, 1));
        assert!(extra.split(257).is_none());
        let part = extra.split(100).unwrap();
        assert_eq!(budget.used(), output_cost + 256);
        drop(part);
        assert_eq!(budget.used(), output_cost + 156);
        drop(output);
        assert_eq!(budget.used(), 156);
        drop(extra);
        assert_eq!(budget.used(), 0);
    }

    #[cfg(feature = "inbound-http")]
    #[test]
    fn merged_reservations_keep_the_same_ledger_and_one_final_refund() {
        let budget = Budget::default();
        let mut retained = budget.reserve(128).unwrap();
        assert!(retained.merge(budget.reserve(256).unwrap()).is_ok());
        assert_eq!(budget.used(), 384);
        let other = Budget::default();
        let rejected = retained.merge(other.reserve(64).unwrap()).err().unwrap();
        assert_eq!(budget.used(), 384);
        assert_eq!(other.used(), 64);
        drop(rejected);
        assert_eq!(other.used(), 0);
        drop(retained);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn ownership_survives_bytes_clone_and_slice() {
        let budget = Budget::default();
        let output = BudgetedBytes::copy(&budget, b"original")
            .unwrap()
            .into_bytes();
        let retained = output.slice(2..5);
        drop(output);
        assert!(budget.used() >= 8);
        assert_eq!(&retained[..], b"igi");
        drop(retained);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn full_workspace_never_waits_and_drop_restores_admission() {
        let budget = Budget::default();
        let reservation = budget.reserve(WORKSPACE).unwrap();
        assert!(BudgetedBytes::new(&budget, 1).is_none());
        drop(reservation);
        assert!(BudgetedBytes::new(&budget, MAX_BODY).is_some());
        assert_eq!(budget.used(), 0);
    }
}

#[cfg(all(test, unix, feature = "inbound-http"))]
#[path = "body_budget/mapped_output_tests.rs"]
mod mapped_output_tests;
