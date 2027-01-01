//! IP Helper snapshots only. No route changes, traffic probes or controller calls.
use crate::engine::adapter_luid;
use anyhow::{bail, ensure, Result};
use std::net::{IpAddr, Ipv6Addr};
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    },
    Networking::WinSock::{NlroWellKnown, AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_LOCAL},
};

#[derive(Clone, Copy)]
struct Route {
    id: u64,
    ip: IpAddr,
    bits: u8,
}

impl Route {
    fn forwarding(self, automatic: bool) -> Result<bool> {
        let bits = self.bits;
        let (width, zeros, loopback, scoped) = match self.ip {
            IpAddr::V4(ip) => (
                32,
                u32::from(ip).trailing_zeros(),
                bits >= 8 && ip.is_loopback(),
                (bits >= 16 && ip.is_link_local())
                    || (bits >= 4 && ip.is_multicast())
                    || (bits == 32 && ip.is_broadcast()),
            ),
            IpAddr::V6(ip) => (
                128,
                u128::from(ip).trailing_zeros(),
                bits == 128 && ip.is_loopback(),
                (bits >= 10 && ip.segments()[0] & 0xffc0 == 0xfe80)
                    || (bits >= 8 && ip.is_multicast()),
            ),
        };
        ensure!(
            self.id != 0 && bits <= width && zeros >= u32::from(width - bits),
            "Windows 返回的路由前缀或接口标识异常"
        );
        // An on-link next hop is normal for a TUN. Exempt only local housekeeping
        // prefixes, never arbitrary directly connected or private unicast routes.
        Ok(!loopback && !(automatic && scoped))
    }

    fn decode(row: &MIB_IPFORWARD_ROW2) -> Result<Option<Self>> {
        if row.Loopback != 0 || (row.ValidLifetime == 0 && row.Immortal == 0) {
            return Ok(None);
        }
        let dest = &row.DestinationPrefix;
        // SAFETY: si_family is the common prefix of both SOCKADDR_INET variants.
        // The address bytes are in network order, including IN_ADDR.S_addr.
        let ip = unsafe {
            match dest.Prefix.si_family {
                AF_INET => IpAddr::from(dest.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                AF_INET6 => IpAddr::from(dest.Prefix.Ipv6.sin6_addr.u.Byte),
                _ => bail!("Windows 返回了无法核实的路由地址族"),
            }
        };
        // SAFETY: NET_LUID_LH.Value is the integer view of the complete LUID.
        let route = Self {
            id: unsafe { row.InterfaceLuid.Value },
            ip,
            bits: dest.PrefixLength,
        };
        let automatic = row.Protocol == MIB_IPPROTO_LOCAL || row.Origin == NlroWellKnown;
        Ok(route.forwarding(automatic)?.then_some(route))
    }
}

struct Table(*mut MIB_IPFORWARD_TABLE2);
impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: only a successful GetIpForwardTable2 transfers this allocation.
        unsafe { FreeMibTable(self.0.cast()) }
    }
}

fn snapshot() -> Result<Vec<Route>> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: AF_UNSPEC requests both families in one allocation. The output
    // pointer stays live for the call and Table frees it even on decode failure.
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut raw) };
    ensure!(
        code == NO_ERROR && !raw.is_null(),
        "无法读取 Windows 路由表（{code}）"
    );
    let table = Table(raw);
    // SAFETY: IP Helper supplies NumEntries contiguous rows, with possible
    // alignment padding before Table. No row reference escapes the owner.
    let rows = unsafe {
        let n = (*table.0).NumEntries as usize;
        ensure!((1..=1_048_576).contains(&n), "Windows 路由表大小异常");
        let start = std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>();
        std::slice::from_raw_parts(start, n)
    };
    rows.iter()
        .filter_map(|row| Route::decode(row).transpose())
        .collect()
}

fn wide_owners(routes: &[Route]) -> Vec<u64> {
    let mut ids: Vec<_> = routes
        .iter()
        .filter(|r| r.bits <= 2)
        .map(|r| r.id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

pub(super) fn owners() -> Result<Vec<u64>> {
    Ok(wide_owners(&snapshot()?))
}

// Merge half-open ranges in u64 so the upper endpoint of 0.0.0.0/0 fits.
// This proves published coverage on one LUID, not route preference or reachability.
fn covers_v4(routes: &[Route], id: u64) -> bool {
    let mut ranges: Vec<_> = routes
        .iter()
        .filter(|r| r.id == id)
        .filter_map(|r| {
            let IpAddr::V4(ip) = r.ip else { return None };
            let start = u64::from(u32::from(ip));
            Some((start, start + (1u64 << (32 - r.bits))))
        })
        .collect();
    ranges.sort_unstable();
    let mut end = 0;
    for (start, limit) in ranges {
        if start > end {
            return false;
        }
        end = end.max(limit);
    }
    end == 1u64 << 32
}

type Link = Option<(u64, bool, bool)>;
fn checked(link: Link) -> Result<Link> {
    if let Some((id, up, inactive)) = link {
        ensure!(id != 0 && up != inactive, "网卡状态尚未明确，暂缓切换");
    }
    Ok(link)
}

fn active_with(
    mut lookup: impl FnMut() -> Result<Link>,
    scan: impl FnOnce() -> Result<Vec<Route>>,
) -> Result<Option<u64>> {
    let before = checked(lookup()?)?;
    let Some((id, true, _)) = before else {
        return Ok(None);
    };
    ensure!(
        covers_v4(&scan()?, id),
        "网卡已启用，但未确认完整的 IPv4 路由"
    );
    ensure!(lookup()? == before, "读取路由期间网卡发生变化");
    Ok(Some(id))
}

pub(super) fn active(alias: &str) -> Result<Option<u64>> {
    active_with(|| adapter_luid(alias), snapshot)
}

fn clear_with(
    expected: Option<u64>,
    mut lookup: impl FnMut() -> Result<Link>,
    scan: impl FnOnce() -> Result<Vec<Route>>,
) -> Result<bool> {
    let before = checked(lookup()?)?;
    ensure!(expected != Some(0), "无效的原网卡标识");
    if let Some((id, up, _)) = before {
        ensure!(
            expected.is_none() || expected == Some(id),
            "同名网卡身份已变化，暂缓切换"
        );
        if up {
            return Ok(false);
        }
    }
    // An alias can vanish before routes retire. Keep following the saved LUID.
    let id = expected.or_else(|| before.map(|link| link.0));
    let routes = scan()?;
    ensure!(lookup()? == before, "读取路由期间网卡发生变化");
    Ok(!routes.iter().any(|r| Some(r.id) == id))
}

pub(super) fn clear(alias: &str, expected: Option<u64>) -> Result<bool> {
    clear_with(expected, || adapter_luid(alias), snapshot)
}

/// Synthetic only, including the sampler failures. Never query the host during self-checks.
pub(super) fn offline_check() -> Result<()> {
    let v4 = |id, first: u8, bits| Route {
        id,
        ip: [first, 0, 0, 0].into(),
        bits,
    };
    let up = || Ok(Some((7, true, false)));
    let down = || Ok(Some((7, false, true)));
    let unknown = || Ok(Some((7, false, false)));
    let failed = || Err(anyhow::anyhow!("synthetic IP Helper failure"));
    let left = v4(7, 0, 1);
    let right = v4(7, 128, 1);
    let v6 = Route {
        id: 7,
        ip: Ipv6Addr::UNSPECIFIED.into(),
        bits: 1,
    };
    let scoped = Route {
        ip: [169u8, 254, 0, 0].into(),
        bits: 16,
        ..left
    };
    ensure!(!scoped.forwarding(true)? && scoped.forwarding(false)?);
    ensure!(!v4(7, 127, 8).forwarding(false)? && v4(7, 10, 8).forwarding(true)?);
    ensure!(v4(7, 0, 33).forwarding(false).is_err() && v4(7, 64, 1).forwarding(false).is_err());
    ensure!(active_with(up, || Ok(vec![v4(7, 0, 0)]))? == Some(7));
    ensure!(active_with(up, || Ok(vec![right, left]))? == Some(7));
    ensure!(active_with(up, || Ok(vec![v4(7, 192, 2), left, v4(7, 128, 2)]))? == Some(7));
    ensure!(active_with(up, || Ok(vec![left, left, v4(8, 128, 1), v6])).is_err());
    ensure!(
        active_with(up, failed).is_err() && active_with(unknown, || Ok(vec![left, right])).is_err()
    );
    ensure!(active_with(down, failed)?.is_none() && active_with(|| Ok(None), failed)?.is_none());
    ensure!(clear_with(Some(7), down, || Ok(vec![v4(8, 0, 0)]))?);
    ensure!(!clear_with(Some(7), up, || Ok(vec![]))?);
    ensure!(!clear_with(Some(7), || Ok(None), || Ok(vec![v6]))?);
    ensure!(!clear_with(None, down, || Ok(vec![v4(7, 10, 24)]))?);
    ensure!(clear_with(Some(8), down, || Ok(vec![])).is_err());
    ensure!(clear_with(Some(7), unknown, || Ok(vec![])).is_err());
    ensure!(clear_with(Some(7), || Ok(None), failed).is_err());
    let mut changed = Some((7, false, true));
    ensure!(clear_with(
        Some(7),
        || Ok(changed.replace((8, false, true))),
        || Ok(vec![])
    )
    .is_err());
    let wide = [right, v4(4, 0, 2), left, Route { id: 8, ..v6 }, v4(9, 0, 3)];
    ensure!(wide_owners(&wide) == [4, 7, 8]);
    Ok(())
}

#[cfg(test)]
#[test]
fn synthetic_route_observations() {
    offline_check().unwrap();
}
