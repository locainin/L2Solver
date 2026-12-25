//! VLAN tag values and bounded zero-allocation inline tag stacks

use crate::MAX_VLAN_TAGS;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::iter::FusedIterator;
use core::ops::{Deref, DerefMut};

/// Typed VLAN tag preserving the original TPID and all TCI bits for later protocol layers
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VlanTag {
    /// Tag Protocol Identifier from the wire
    pub tpid: u16,
    /// Tag Control Information from the wire
    pub tci: u16,
}

impl VlanTag {
    /// Return the twelve-bit VLAN identifier (VID) from the TCI field
    #[must_use]
    pub const fn vid(self) -> u16 {
        self.tci & 0x0fff
    }

    /// Return a copy whose TCI retains only the twelve-bit VID (clearing PCP and DEI)
    #[must_use]
    pub const fn with_vid_only(self) -> Self {
        Self {
            tpid: self.tpid,
            tci: self.vid(),
        }
    }
}

/// Error returned when inserting into [`VlanTags`] would exceed [`MAX_VLAN_TAGS`]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlanTagsCapacityError {
    /// Maximum number of tags supported by [`VlanTags`]
    pub max: usize,
}

impl fmt::Display for VlanTagsCapacityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "VLAN tag stack exceeds maximum capacity of {} tags",
            self.max
        )
    }
}

impl std::error::Error for VlanTagsCapacityError {}

/// Inline zero-allocation VLAN tag stack holding up to [`MAX_VLAN_TAGS`] tags on the stack
///
/// Occupies 18 bytes (`[VlanTag; 4]` plus a 1-byte length), smaller than a heap `Vec<VlanTag>`
/// while avoiding per-frame allocations on hot paths
#[derive(Clone, Copy)]
pub struct VlanTags {
    tags: [VlanTag; MAX_VLAN_TAGS],
    len: u8,
}

impl VlanTags {
    /// Construct an empty inline VLAN tag stack
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tags: [VlanTag { tpid: 0, tci: 0 }; MAX_VLAN_TAGS],
            len: 0,
        }
    }

    /// Construct from up to [`MAX_VLAN_TAGS`] tags, rejecting longer slices
    ///
    /// # Errors
    ///
    /// Returns [`VlanTagsCapacityError`] when `tags.len() > MAX_VLAN_TAGS`
    pub fn try_from_slice(tags: &[VlanTag]) -> Result<Self, VlanTagsCapacityError> {
        if tags.len() > MAX_VLAN_TAGS {
            return Err(VlanTagsCapacityError { max: MAX_VLAN_TAGS });
        }
        let mut stack = Self::new();
        for &tag in tags {
            stack.try_push(tag)?;
        }
        Ok(stack)
    }

    /// Construct from `tags`, copying at most [`MAX_VLAN_TAGS`] entries without panicking
    #[must_use]
    pub fn from_slice(tags: &[VlanTag]) -> Self {
        Self::from_iter_bounded(tags.iter().copied())
    }

    /// Construct from an iterator, keeping at most [`MAX_VLAN_TAGS`] tags in order
    #[must_use]
    pub fn from_iter_bounded(tags: impl IntoIterator<Item = VlanTag>) -> Self {
        let mut stack = Self::new();
        for tag in tags {
            if !stack.push(tag) {
                break;
            }
        }
        stack
    }

    /// Return the number of stored VLAN tags
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Return `true` when no VLAN tags are stored
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrow the active VLAN tags as a slice
    #[must_use]
    pub fn as_slice(&self) -> &[VlanTag] {
        self.tags.get(..self.len()).unwrap_or(&self.tags)
    }

    /// Mutably borrow the active VLAN tags as a slice
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [VlanTag] {
        let len = self.len().min(MAX_VLAN_TAGS);
        self.tags
            .split_at_mut_checked(len)
            .map_or(&mut [], |(head, _)| head)
    }

    /// Append one tag if capacity permits
    ///
    /// # Errors
    ///
    /// Returns [`VlanTagsCapacityError`] when [`MAX_VLAN_TAGS`] tags are already present
    pub fn try_push(&mut self, tag: VlanTag) -> Result<(), VlanTagsCapacityError> {
        let index = self.len();
        let Some(slot) = self.tags.get_mut(index) else {
            return Err(VlanTagsCapacityError { max: MAX_VLAN_TAGS });
        };
        *slot = tag;
        self.len += 1;
        Ok(())
    }

    /// Append one tag, returning `true` on success or `false` when already at capacity
    pub fn push(&mut self, tag: VlanTag) -> bool {
        self.try_push(tag).is_ok()
    }

    /// Remove all stored tags and reset unused slots
    pub const fn clear(&mut self) {
        *self = Self::new();
    }

    /// Copy the active tags into a newly allocated `Vec<VlanTag>`
    #[must_use]
    pub fn to_vec(self) -> Vec<VlanTag> {
        self.as_slice().to_vec()
    }
}

impl Default for VlanTags {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for VlanTags {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(formatter)
    }
}

impl PartialEq for VlanTags {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for VlanTags {}

impl PartialOrd for VlanTags {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for VlanTags {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl Hash for VlanTags {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl Deref for VlanTags {
    type Target = [VlanTag];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for VlanTags {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl AsRef<[VlanTag]> for VlanTags {
    fn as_ref(&self) -> &[VlanTag] {
        self.as_slice()
    }
}

impl Borrow<[VlanTag]> for VlanTags {
    fn borrow(&self) -> &[VlanTag] {
        self.as_slice()
    }
}

impl PartialEq<[VlanTag]> for VlanTags {
    fn eq(&self, other: &[VlanTag]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[VlanTag]> for VlanTags {
    fn eq(&self, other: &&[VlanTag]) -> bool {
        self.as_slice() == *other
    }
}

impl<const N: usize> PartialEq<[VlanTag; N]> for VlanTags {
    fn eq(&self, other: &[VlanTag; N]) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<Vec<VlanTag>> for VlanTags {
    fn eq(&self, other: &Vec<VlanTag>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<VlanTags> for Vec<VlanTag> {
    fn eq(&self, other: &VlanTags) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl TryFrom<&[VlanTag]> for VlanTags {
    type Error = VlanTagsCapacityError;

    fn try_from(tags: &[VlanTag]) -> Result<Self, Self::Error> {
        Self::try_from_slice(tags)
    }
}

impl TryFrom<Vec<VlanTag>> for VlanTags {
    type Error = VlanTagsCapacityError;

    fn try_from(tags: Vec<VlanTag>) -> Result<Self, Self::Error> {
        Self::try_from_slice(&tags)
    }
}

impl From<VlanTags> for Vec<VlanTag> {
    fn from(tags: VlanTags) -> Self {
        tags.to_vec()
    }
}

/// By-value iterator over [`VlanTags`]
#[derive(Clone, Debug)]
pub struct VlanTagsIntoIter {
    tags: [VlanTag; MAX_VLAN_TAGS],
    front: u8,
    back: u8,
}

impl Iterator for VlanTagsIntoIter {
    type Item = VlanTag;

    fn next(&mut self) -> Option<Self::Item> {
        if self.front >= self.back {
            return None;
        }
        let tag = self.tags.get(usize::from(self.front)).copied()?;
        self.front += 1;
        Some(tag)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = usize::from(self.back.saturating_sub(self.front));
        (remaining, Some(remaining))
    }
}

impl DoubleEndedIterator for VlanTagsIntoIter {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.front >= self.back {
            return None;
        }
        self.back -= 1;
        self.tags.get(usize::from(self.back)).copied()
    }
}

impl ExactSizeIterator for VlanTagsIntoIter {}

impl FusedIterator for VlanTagsIntoIter {}

impl IntoIterator for VlanTags {
    type Item = VlanTag;
    type IntoIter = VlanTagsIntoIter;

    fn into_iter(self) -> Self::IntoIter {
        VlanTagsIntoIter {
            tags: self.tags,
            front: 0,
            back: self.len,
        }
    }
}

impl<'a> IntoIterator for &'a VlanTags {
    type Item = &'a VlanTag;
    type IntoIter = core::slice::Iter<'a, VlanTag>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<'a> IntoIterator for &'a mut VlanTags {
    type Item = &'a mut VlanTag;
    type IntoIter = core::slice::IterMut<'a, VlanTag>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_mut_slice().iter_mut()
    }
}
