use l2_core::{MAX_VLAN_TAGS, TPID_8021AD, TPID_8021Q, VlanTag, VlanTags, VlanTagsCapacityError};
use std::collections::BTreeSet;
use std::hash::{DefaultHasher, Hash, Hasher};

const fn tag(tpid: u16, tci: u16) -> VlanTag {
    VlanTag { tpid, tci }
}

fn hash_value(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[test]
fn vlan_tags_inline_layout_is_compact_and_copy() {
    assert_eq!(core::mem::size_of::<VlanTags>(), 18);
    assert!(core::mem::size_of::<VlanTags>() < core::mem::size_of::<Vec<VlanTag>>());

    let mut stack = VlanTags::new();
    assert!(stack.is_empty());
    assert_eq!(stack.len(), 0);
    assert!(stack.push(tag(TPID_8021AD, 0x2064)));
    let copied = stack;
    assert_eq!(copied, stack);
    assert_eq!(copied.len(), 1);
    assert_eq!(copied.first().map(|entry| entry.vid()), Some(100));
    assert_eq!(
        copied.first().map(|entry| entry.with_vid_only()),
        Some(tag(TPID_8021AD, 100))
    );
}

#[test]
fn vlan_tags_capacity_and_clearing_preserve_invariants() {
    let mut stack = VlanTags::new();
    for id in 1..=u16::try_from(MAX_VLAN_TAGS).unwrap_or(0) {
        assert_eq!(stack.try_push(tag(TPID_8021Q, id)), Ok(()));
    }
    assert_eq!(stack.len(), MAX_VLAN_TAGS);
    assert_eq!(
        stack.try_push(tag(TPID_8021Q, 99)),
        Err(VlanTagsCapacityError { max: MAX_VLAN_TAGS })
    );
    assert!(!stack.push(tag(TPID_8021Q, 99)));

    let five = [tag(TPID_8021Q, 1); MAX_VLAN_TAGS + 1];
    assert_eq!(
        VlanTags::try_from_slice(&five),
        Err(VlanTagsCapacityError { max: MAX_VLAN_TAGS })
    );
    assert_eq!(VlanTags::from_slice(&five).len(), MAX_VLAN_TAGS);

    // Clearing must match a fresh stack across Eq, Ord, and Hash
    stack.clear();
    let fresh = VlanTags::default();
    assert!(stack.is_empty());
    assert_eq!(stack, fresh);
    assert_eq!(stack.cmp(&fresh), core::cmp::Ordering::Equal);
    assert_eq!(hash_value(&stack), hash_value(&fresh));
}

#[test]
fn vlan_tags_ergonomic_traits_and_iterators() {
    let first = tag(TPID_8021AD, 100);
    let second = tag(TPID_8021Q, 200);
    let stack = VlanTags::from_slice(&[first, second]);

    assert_eq!(stack, [first, second]);
    assert_eq!(stack, &[first, second][..]);
    assert_eq!(stack, vec![first, second]);
    assert_eq!(vec![first, second], stack);
    assert_eq!(stack.as_ref(), &[first, second]);
    assert_eq!(format!("{stack:?}"), format!("{:?}", &[first, second][..]));

    let forward: Vec<VlanTag> = stack.into_iter().collect();
    assert_eq!(forward, vec![first, second]);

    let mut iter = stack.into_iter();
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.next_back(), Some(second));
    assert_eq!(iter.len(), 1);
    assert_eq!(iter.next(), Some(first));
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next_back(), None);

    let set = BTreeSet::from([stack, VlanTags::from_slice(&[first])]);
    assert_eq!(set.len(), 2);
}
