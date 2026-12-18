use super::*;
use serde_json::json;

#[test]
fn wan_config_requires_explicit_costs_and_bound_devices() {
    let mut cfg: Config = serde_json::from_value(json!({
        "role":"client", "private_key_file":"/unused", "peer_public_key":"01".repeat(32),
        "tun":{"name":"rt0","local":"10.7.0.1","peer":"10.7.0.2"},
        "traffic":{"realtime_tcp_ports":[5202]},
        "paths":[
            {"name":"wired","interface":"eth0","local":"0.0.0.0:0","peer":"192.0.2.1:443","wan_cost_ms":0},
            {"name":"lte","interface":"wwan0","local":"0.0.0.0:0","peer":"192.0.2.1:444","wan_cost_ms":25}
        ]
    })).unwrap();
    cfg.validate().unwrap();
    cfg.paths[1].wan_cost_ms = None;
    assert!(cfg.validate().is_err());
    cfg.paths[1].wan_cost_ms = Some(25);
    cfg.paths[1].interface = None;
    assert!(cfg.validate().is_err());
    cfg.paths[1].interface = Some("eth0".into());
    cfg.paths[1].local.set_port(10000);
    assert!(cfg.validate().is_err());
}

#[test]
fn wan_tcp_port_matches_both_directions_but_not_fragments() {
    let traffic = Traffic {
        realtime_tcp_ports: vec![5202],
        ..Traffic::default()
    };
    let mut ip = [0; 40];
    ip[0] = 0x45;
    ip[9] = 6;
    ip[32] = 0x50;
    for offset in [20, 22] {
        ip[20..24].fill(0);
        ip[offset..offset + 2].copy_from_slice(&5202u16.to_be_bytes());
        assert_eq!(
            crate::packet::classify(&ip, &traffic),
            perekat_path_policy::TrafficClass::Realtime
        );
    }
    ip[7] = 1;
    assert_eq!(
        crate::packet::classify(&ip, &traffic),
        perekat_path_policy::TrafficClass::Bulk
    );
}
