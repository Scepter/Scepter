use super::*;

fn setup(name: &str) -> (PathBuf, Cache) {
    let root = std::env::temp_dir().join(format!("scepter-cache-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cache = Cache::new(&root);
    (root, cache)
}

/// 写进去的原样读出来：BOM、CRLF、空的 ETag；同一个键的后写的替换前面的。
#[test]
fn round_trip() {
    let (root, cache) = setup("round");
    let key = cache_key("a", "https://x.test/a");
    assert!(cache.load(&key).unwrap().is_none());
    assert_eq!(cache.checked_at(&key), None);
    assert!(!cache.touch(&key, "x").unwrap());
    let text = "\u{feff}rule-set-version: 1\r\nentries:\r\n";
    for etag in [None, Some("W/\"1\"")] {
        cache.store(&key, etag, text).unwrap();
        let read = cache.load(&key).unwrap().unwrap();
        assert_eq!((read.etag.as_deref(), &*read.text), (etag, text));
        assert_eq!(cache.etag(&key).as_deref(), etag);
    }
    // 换了 tag、URL 都是另一份
    assert_ne!(key, cache_key("b", "https://x.test/a"));
    assert_ne!(key, cache_key("a", "https://x.test/b"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn touch_renews_only_the_time() {
    let (root, cache) = setup("touch");
    cache.store("k", Some("\"1\""), "text").unwrap();
    let old = SystemTime::now() - Duration::from_secs(7200);
    let file = File::options().write(true).open(cache.path("k")).unwrap();
    file.set_times(FileTimes::new().set_modified(old)).unwrap();
    assert!(cache.checked_at("k").unwrap().elapsed().unwrap() > Duration::from_secs(7000));
    assert!(!cache.touch("k", "\"2\"").unwrap(), "换过了，不续期");
    assert!(cache.checked_at("k").unwrap().elapsed().unwrap() > Duration::from_secs(7000));
    assert!(cache.touch("k", "\"1\"").unwrap());
    assert!(cache.checked_at("k").unwrap().elapsed().unwrap() < Duration::from_secs(60));
    assert_eq!(cache.load("k").unwrap().unwrap().text, "text");
    std::fs::remove_dir_all(&root).unwrap();
}

/// 坏的报错；写的时候清掉很久以前留下的临时文件，别的不动。
#[test]
fn damaged_and_leftovers() {
    let (root, cache) = setup("damaged");
    cache.store("k", None, "x").unwrap();
    for bad in [&b""[..], b"no newline", &[b'a'; HEAD_LIMIT + 9], b"\n\xff"] {
        std::fs::write(cache.path("k"), bad).unwrap();
        assert!(cache.load("k").is_err());
        assert_eq!(cache.etag("k"), None);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("elsewhere"), cache.path("link")).unwrap();
        assert!(cache.load("link").is_err());
    }
    let temp = |suffix: &str| cache.dir.join(format!(".k.cache.{suffix}.tmp"));
    let (old, new) = (temp("0123456789abcdef"), temp("fedcba9876543210"));
    std::fs::write(&new, "x").unwrap();
    let file = File::create(&old).unwrap();
    let long_ago = SystemTime::now() - TEMP_EXPIRES * 2;
    file.set_times(FileTimes::new().set_modified(long_ago))
        .unwrap();
    cache.store("k", None, "y").unwrap();
    assert!(!old.exists() && new.exists());
    std::fs::remove_dir_all(&root).unwrap();
}
