//! apple/config-ios.yaml 要能通过托管模式的检查。

#[test]
fn sample_config_is_valid() {
    let text = include_str!("../../apple/config-ios.yaml");
    let tun = spectra::Config::parse(text).unwrap().hosted_tun().unwrap();
    assert_eq!(tun.mtu, 1500);
    assert_eq!(tun.routes, vec!["0.0.0.0/0".parse().unwrap()]);
    assert_eq!(
        tun.dns,
        vec!["172.19.0.2".parse::<std::net::IpAddr>().unwrap()]
    );
}
