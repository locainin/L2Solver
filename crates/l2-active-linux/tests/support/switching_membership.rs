use std::{collections::BTreeMap, error::Error};

/// Snapshot multicast address user counts on the selected interface
pub fn snapshot(index: u32) -> Result<BTreeMap<String, u32>, Box<dyn Error>> {
    let mut result = BTreeMap::new();
    for line in std::fs::read_to_string("/proc/net/dev_mcast")?.lines() {
        let mut fields = line.split_whitespace();
        let Some(raw_index) = fields.next() else {
            continue;
        };
        let _name = fields.next();
        let users = fields
            .next()
            .ok_or("missing multicast user count")?
            .parse::<u32>()?;
        let _global = fields.next();
        let address = fields.next().ok_or("missing multicast address")?;
        if raw_index.parse::<u32>()? == index {
            result.insert(address.to_owned(), users);
        }
    }
    Ok(result)
}

pub struct Guard {
    ifindex: u32,
    before: BTreeMap<String, u32>,
}

impl Guard {
    pub fn capture(ifindex: u32) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            ifindex,
            before: snapshot(ifindex)?,
        })
    }

    pub fn assert_added(
        &self,
        groups: impl IntoIterator<Item = String>,
    ) -> Result<(), Box<dyn Error>> {
        let mut expected = self.before.clone();
        for address in groups {
            let count = expected.entry(address).or_default();
            *count = count.checked_add(1).ok_or("multicast count overflow")?;
        }
        assert_eq!(
            snapshot(self.ifindex)?,
            expected,
            "unexpected multicast memberships"
        );
        Ok(())
    }

    pub fn assert_restored(&self) -> Result<(), Box<dyn Error>> {
        assert_eq!(snapshot(self.ifindex)?, self.before);
        Ok(())
    }
}
