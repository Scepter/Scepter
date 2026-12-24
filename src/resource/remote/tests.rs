use super::*;

#[test]
fn urls() {
    let u = RemoteUrl::parse("https://assets.oxio.uno/rules/geo/geosite/scepter/tiktok@!cn.yaml")
        .unwrap();
    assert_eq!((u.host.as_str(), u.port), ("assets.oxio.uno", 443));
    assert_eq!(u.path, "/rules/geo/geosite/scepter/tiktok@!cn.yaml");
    let u = RemoteUrl::parse("https://a.example:8443?token=x").unwrap();
    assert_eq!((u.port, u.path.as_str()), (8443, "/?token=x"));
    assert_eq!(u.display(), "https://a.example:8443/");
    let u = RemoteUrl::parse("https://[2001:db8::1]/x").unwrap();
    assert_eq!(u.host_header(), "[2001:db8::1]");
    for bad in [
        "http://a.example/x",
        "https://user:pw@a.example/x",
        "https://a.example/x#y",
        "https://a.example:0/x",
        "https://a.example:99999/x",
        "https:///x",
        "https://a b/x",
        "https://[::1/x",
    ] {
        assert!(RemoteUrl::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn intervals_and_backoff() {
    assert_eq!(check_interval(None).unwrap(), DEFAULT_INTERVAL);
    assert!(check_interval(Some(Duration::from_secs(59 * 60))).is_err());
    let hour = Duration::from_secs(3600);
    let b1 = backoff(1, DEFAULT_INTERVAL);
    assert!(
        b1 >= Duration::from_secs(54) && b1 <= Duration::from_secs(66),
        "{b1:?}"
    );
    let b20 = backoff(20, DEFAULT_INTERVAL);
    assert!(b20 <= hour, "{b20:?}");
    assert!(backoff(20, hour) <= hour);
    assert!(backoff(30, DEFAULT_INTERVAL) <= hour);
}
