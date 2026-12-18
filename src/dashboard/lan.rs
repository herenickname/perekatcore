//! Poll only our lease's four bounded sets, never expose keys to HTTP.
use super::*;
use std::{collections::BTreeMap, net::Ipv4Addr, process::Command};

pub type Source = (&'static str, String, String);
#[derive(Default, Serialize)]
pub struct Devices {
    pub available: bool,
    full: bool,
    rows: BTreeMap<usize, [u64; 4]>,
}

pub fn watch(source: Source, h: std::sync::Weak<Mutex<History>>) {
    let _ = thread::Builder::new()
        .name("perekat-lan".into())
        .spawn(move || {
            let mut ids = BTreeMap::new();
            while h.strong_count() > 0 {
                let result = read(&source, &mut ids).unwrap_or_default();
                if let Some(h) = h.upgrade() {
                    h.lock().unwrap().devices = Some(result);
                }
                thread::sleep(Duration::from_secs(5));
            }
        });
}
pub(super) fn read(
    (family, table, owner): &Source,
    ids: &mut BTreeMap<Ipv4Addr, usize>,
) -> Option<Devices> {
    let mut result = Devices {
        available: true,
        ..Default::default()
    };
    for (i, name) in ["direct_tx", "direct_rx", "tunnel_tx", "tunnel_rx"]
        .iter()
        .enumerate()
    {
        let output = Command::new("nft")
            .args(["-j", "-n", "list", "set", family, table, name])
            .output()
            .ok()?;
        if !output.status.success() || output.stdout.len() > 262144 {
            return None;
        }
        let json: Value = serde_json::from_slice(&output.stdout).ok()?;
        let set = json["nftables"]
            .as_array()?
            .iter()
            .find_map(|v| v.get("set"))?;
        if set["comment"] != format!("{owner}.{name}") {
            return None;
        }
        let Some(elements) = set.get("elem") else {
            continue;
        };
        let items = elements.as_array()?;
        result.full |= items.len() >= 256;
        for v in items {
            let elem = &v["elem"];
            let addr = elem["val"].as_str()?.parse().ok()?;
            let next = ids.len() + 1;
            if next > 1024 && !ids.contains_key(&addr) {
                return None;
            }
            let id = *ids.entry(addr).or_insert(next);
            result.rows.entry(id).or_default()[i] = elem["counter"]["bytes"].as_u64()?;
        }
    }
    Some(result)
}
