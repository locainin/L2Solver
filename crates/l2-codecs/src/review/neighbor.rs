//! IPv6 neighbor discovery option bounds and router timers

use super::{Fields, minimum, number};

pub(super) fn parse(body: &[u8]) -> Option<Fields> {
    let &kind = body.first()?;
    let fixed = match kind {
        133 => 8,
        134 => 16,
        135 | 136 => 24,
        137 => 40,
        _ => return None,
    };
    let (header, mut options) = body.split_at_checked(fixed)?;
    let mut fields = Fields::from([("nd.type", kind.into())]);
    if kind == 134 {
        let [_, _, _, _, _, _, hi, lo, reachable @ ..] = header else {
            return None;
        };
        let (time, retrans) = reachable.split_at_checked(4)?;
        fields.extend([
            (
                "ra.router_lifetime_seconds",
                u16::from_be_bytes([*hi, *lo]).into(),
            ),
            ("ra.reachable_time_ms", number(time)?.into()),
            ("ra.retrans_timer_ms", number(retrans)?.into()),
            ("ra.prefix_count", 0),
            ("ra.rdnss_present", 0),
            ("ra.dnssl_present", 0),
        ]);
    }
    let mut count = 0;
    while !options.is_empty() {
        let &[code, units @ 1..=255] = options.first_chunk::<2>()? else {
            return None;
        };
        let (option, rest) = options.split_at_checked(usize::from(units) * 8)?;
        if kind == 134 {
            router_option(&mut fields, code, option)?;
        }
        count += 1;
        options = rest;
    }
    fields.insert("nd.option_count", count);
    Some(fields)
}

fn router_option(fields: &mut Fields, code: u8, option: &[u8]) -> Option<()> {
    match code {
        3 => {
            let [_, 4, 0..=128, _, tail @ ..] = option else {
                return None;
            };
            let valid = number(tail.get(..4)?)?;
            let preferred = number(tail.get(4..8)?)?;
            if preferred > valid {
                return None;
            }
            *fields.get_mut("ra.prefix_count")? += 1;
            minimum(fields, "ra.min_valid_lifetime_seconds", valid);
            minimum(fields, "ra.min_preferred_lifetime_seconds", preferred);
        }
        5 => {
            let mtu = number(option.get(4..)?)?;
            if fields.insert("ra.mtu", mtu.into()).is_some() {
                return None;
            }
        }
        25 => {
            let servers = option.get(8..)?;
            if servers.is_empty() || !servers.len().is_multiple_of(16) {
                return None;
            }
            fields.insert("ra.rdnss_present", 1);
        }
        31 => {
            domains(option.get(8..)?)?;
            fields.insert("ra.dnssl_present", 1);
        }
        _ => (),
    }
    Some(())
}

// DNSSL uses uncompressed, zero-terminated names with final alignment padding
fn domains(mut data: &[u8]) -> Option<()> {
    loop {
        let start = data.len();
        while let [len @ 1..=63, rest @ ..] = data {
            data = rest.get(usize::from(*len)..)?;
        }
        if !(1..255).contains(&(start - data.len())) {
            return None;
        }
        data = data.strip_prefix(&[0])?;
        if data.len() < 8 && data.iter().all(|&byte| byte == 0) {
            return Some(());
        }
    }
}
