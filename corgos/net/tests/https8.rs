//! Exercise the guest benchmark's selection and counter checks on the host.
#![cfg(feature = "tls")]

extern crate alloc;

#[path = "../../user/apps/src/bin/stresstest/counters.rs"]
mod counters;

#[path = "../../user/apps/src/bin/stresstest/plan.rs"]
mod plan;
use plan::Plan;

const ETH: &str = "IFACE eth0 UP 00:01:02:03:04:05 10.0.2.15/24 0 0 dhcp 1 2 3 100 200\n";
const USB: &str = "IFACE usb1 UP 00:01:02:03:04:06 10.0.2.15/24 0 0 static 1 2 3 500 600\n";
const DOWN: &str = "IFACE wlan0 DOWN 00:01:02:03:04:07 0.0.0.0/0 0 0 no-carrier 0 0 0 0 0\n";
const WAIT: &str = "IFACE eth1 UP 00:01:02:03:04:08 0.0.0.0/0 0 0 dhcp-wait 0 0 0 0 0\n";
const LO: &str = "IFACE lo UP 00:00:00:00:00:00 127.0.0.1/8 0 0 static 0 0 0 0 0\n";

fn args(flags: &str) -> Vec<String> {
    format!("--https8 https://10.0.2.2:8443 {flags}")
        .split_ascii_whitespace()
        .map(String::from)
        .collect()
}

#[test]
fn all_and_explicit_selections_distinguish_equal_addresses() {
    let text = [DOWN, ETH, LO, WAIT, USB].concat();
    let all = args("--nic all");
    let plan = Plan::parse(&all, &text).unwrap();
    assert_eq!(plan.url, "https://10.0.2.2:8443");
    assert!(plan.nics.iter().all(|n| n.bytes == 2048 * 1024));
    assert_eq!(plan.nics.len(), 2);
    assert_eq!(plan.nics[0].name, "eth0");
    assert_eq!(plan.nics[1].name, "usb1");
    let selected = args("1 --nic usb1 --nic eth0");
    let plan = Plan::parse(&selected, &text).unwrap();
    assert_eq!(plan.nics[0].name, "usb1");
    assert_eq!(plan.nics[1].name, "eth0");
    assert!(plan.nics.iter().all(|n| n.bytes == 1024));
    let realtek = ETH.replace("eth0", "rtl8168-eth0");
    let named = args("--nic rtl8168-eth0");
    assert!(Plan::parse(&named, &realtek).is_ok());
    assert!(Plan::parse(&args("--nic rtl8168-eth1"), &realtek).is_err());
    assert_eq!(
        Plan::parse(&args("--nic usb1"), &text).unwrap().nics.len(),
        1
    );
}

#[test]
fn missing_inactive_or_ambiguous_selection_never_uses_default_route() {
    let text = [DOWN, ETH, LO, WAIT, USB].concat();
    for bad in [
        "",
        "--nic",
        "--nic lo",
        "--nic wlan0",
        "--nic eth1",
        "--nic absent",
        "--nic eth0 --nic eth0",
        "--nic eth0=2 --nic eth0",
        "--nic eth0=2=3",
        "--nic eth0=",
        "--nic eth0=0",
        "--nic eth0=262145",
        "--nic all=2",
        "--nic all --nic eth0",
        "--nic eth0 --nic absent",
        "0 --nic all",
        "262145 --nic all",
        "-1 --nic eth0",
        "--nic eth0 10",
    ] {
        assert!(Plan::parse(&args(bad), &text).is_err(), "{bad}");
    }
    for invalid in [
        [LO, DOWN, WAIT].concat(),
        [ETH, ETH].concat(),
        String::from("IFACE broken"),
    ] {
        assert!(Plan::parse(&args("--nic all"), &invalid).is_err());
    }
    for bad in [
        "http://10.0.2.2",
        "https://localhost",
        "https://0.0.0.0",
        "https://127.0.0.2",
        "https://10.0.2.15",
        "https://224.0.0.251",
        "https://255.255.255.255",
    ] {
        let mut request = args("--nic all");
        request[1] = String::from(bad);
        assert!(Plan::parse(&request, &text).is_err(), "{bad}");
    }
}

#[test]
fn faster_interface_can_run_longer_transfers_without_weakening_counter_checks() {
    let request = args("1 --nic usb1 --nic eth0=2");
    let plan = Plan::parse(&request, &[ETH, USB].concat()).unwrap();
    assert_eq!(plan.nics[0].bytes, 1024);
    assert_eq!(plan.nics[1].bytes, 2048);
    let eth = ETH.replace("100 200", "16484 16584");
    let usb = USB.replace("500 600", "8692 8792");
    assert!(plan.verify(&format!("{eth}{usb}")).is_ok());
    for bad in [eth.replace("16484", "16483"), eth.replace("16584", "16583")] {
        assert!(plan.verify(&format!("{bad}{usb}")).is_err());
    }
}

#[test]
fn every_selected_nic_must_carry_both_directions_without_counter_reset() {
    let request = args("1 --nic all");
    let plan = Plan::parse(&request, &[ETH, USB].concat()).unwrap();
    let eth = ETH.replace("100 200", "1000000 1000000");
    let updated = USB.replace("500 600", "8692 8792");
    assert!(plan.verify(&format!("{updated}{eth}")).is_ok());
    for bad in [
        String::new(),
        updated.replace("8692", "8691"),
        updated.replace("8792", "8791"),
        updated.replace("8692 8792", "10 10"),
        updated.replace("10.0.2.15", "10.0.2.16"),
        updated.replace("04:06", "04:00"),
    ] {
        assert!(plan.verify(&format!("{eth}{bad}")).is_err());
    }
}
