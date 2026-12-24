use super::*;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scepter-cache-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn write_commit_read_and_gc() {
    let root = temp("basic");
    let cache = Cache::open(&root).unwrap();
    let (tag, url) = ("cn", "https://a.example/cn.yaml");
    assert_eq!(cache.manifest(tag, url).unwrap().current, None);

    let mut v1 = cache.write_body(tag, url, b"one").unwrap();
    v1.etag = Some("\"1\"".into());
    let mut m = cache.manifest(tag, url).unwrap();
    m.current = Some(v1.clone());
    cache.commit(&m).unwrap();
    assert_eq!(cache.manifest(tag, url).unwrap(), m);
    assert_eq!(cache.read(&v1, 16).unwrap().as_deref(), Some(&b"one"[..]));
    // 超过上限、换了 url、换了 tag 都读不到
    assert_eq!(cache.read(&v1, 2).unwrap(), None);
    assert_eq!(
        cache
            .manifest(tag, "https://b.example/cn.yaml")
            .unwrap()
            .current,
        None
    );
    assert_eq!(cache.manifest("cn2", url).unwrap().current, None);

    // 新正文成为候选后再提升：旧正文被删掉
    let v2 = cache.write_body(tag, url, b"two").unwrap();
    m.candidate = Some(v2.clone());
    cache.commit(&m).unwrap();
    assert!(root.join(SUBDIR).join(&v1.file).exists());
    m.current = m.candidate.take();
    cache.commit(&m).unwrap();
    assert!(!root.join(SUBDIR).join(&v1.file).exists());
    assert_eq!(cache.read(&v2, 16).unwrap().as_deref(), Some(&b"two"[..]));

    // 正文被改过：SHA-256 对不上就当没有
    std::fs::write(root.join(SUBDIR).join(&v2.file), b"tw0").unwrap();
    assert_eq!(cache.read(&v2, 16).unwrap(), None);
    assert!(!cache.intact(&v2, 16));
    // 没有留下临时文件
    let leftovers: Vec<_> = std::fs::read_dir(root.join(SUBDIR))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
    std::fs::remove_dir_all(&root).unwrap();
}

/// 写到一半被打断（临时文件还没 rename）留下的临时文件在下一次提交时清掉，哪份名单的都一样；
/// 不是我们起的名字不动。
#[test]
fn commit_removes_interrupted_writes() {
    let root = temp("interrupted");
    let cache = Cache::open(&root).unwrap();
    let (tag, url) = ("cn", "https://a.example/cn.yaml");
    let dir = root.join(SUBDIR);
    let other = key("other", "https://b.example/x.yaml");
    let leftovers = [
        format!(
            ".{}-0123456789abcdef.yaml.00112233aabbccdd.tmp",
            key(tag, url)
        ),
        format!(".{other}.meta.ffeeddccbbaa9988.tmp"),
    ];
    let foreign = [
        ".DS_Store",
        ".a.b.tmp",
        "notes.tmp",
        ".x.0011223344556677.tmp.bak",
    ];
    for name in leftovers.iter().map(String::as_str).chain(foreign) {
        std::fs::write(dir.join(name), b"partial").unwrap();
    }
    let mut m = cache.manifest(tag, url).unwrap();
    m.current = Some(cache.write_body(tag, url, b"one").unwrap());
    cache.commit(&m).unwrap();
    for name in &leftovers {
        assert!(!dir.join(name).exists(), "{name}");
    }
    for name in foreign {
        assert!(dir.join(name).exists(), "{name}");
    }
    assert_eq!(
        fs::temp_name(".a.yaml.0123456789abcdef.tmp"),
        Some("a.yaml")
    );
    assert_eq!(fs::temp_name("..0123456789abcdef.tmp"), None);
    assert_eq!(fs::temp_name(".a.0123456789abcdeg.tmp"), None);
    std::fs::remove_dir_all(&root).unwrap();
}

/// 核对正文是边读边算的：比读缓冲大得多的正文照样核对，最后一个字节改了也看得出；上限按实际读到的算。
#[test]
fn intact_hashes_while_reading() {
    let root = temp("large");
    let cache = Cache::open(&root).unwrap();
    let (tag, url) = ("big", "https://a.example/big.yaml");
    let body: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let v = cache.write_body(tag, url, &body).unwrap();
    assert!(cache.intact(&v, body.len()));
    assert!(!cache.intact(&v, body.len() - 1), "超过上限");
    let mut tampered = body.clone();
    *tampered.last_mut().unwrap() ^= 1;
    std::fs::write(root.join(SUBDIR).join(&v.file), &tampered).unwrap();
    assert!(!cache.intact(&v, body.len()));
    // 同样的内容再写一次：看出正文坏了，重写
    assert_eq!(cache.write_body(tag, url, &body).unwrap(), v);
    assert!(cache.intact(&v, body.len()));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn lock_is_exclusive_across_handles() {
    let root = temp("lock");
    let path = root.join(".lock");
    let cancel = Default::default();
    let held = lock(&path, &cancel).unwrap();
    // flock 按打开的文件算：另一个打开（同进程也一样）拿不到
    let other = open_lock(&path).unwrap();
    assert!(other.try_lock().is_err());
    drop(held);
    other.try_lock().unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn rejects_bad_manifests_and_links() {
    let root = temp("bad");
    let cache = Cache::open(&root).unwrap();
    let (tag, url) = ("x", "https://a.example/x.yaml");
    let meta = root.join(SUBDIR).join(format!("{}.meta", key(tag, url)));
    std::fs::write(&meta, "not: [valid").unwrap();
    assert_eq!(cache.manifest(tag, url).unwrap().current, None);
    // 清单里的文件名指到别处
    let escape = Manifest {
        tag: tag.into(),
        url_sha256: sha256_hex(url.as_bytes()),
        url: url.into(),
        current: Some(Version {
            file: "../../etc/passwd".into(),
            sha256: "00".into(),
            etag: None,
            fetched_at: 0,
            validated_at: 0,
        }),
        candidate: None,
        checked_at: None,
        error: None,
    };
    std::fs::write(&meta, serde_yaml_ng::to_string(&escape).unwrap()).unwrap();
    assert_eq!(cache.manifest(tag, url).unwrap().current, None);
    // 清单里没有 URL 原文
    assert!(
        !std::fs::read_to_string(&meta)
            .unwrap()
            .contains("a.example")
    );
    // 候选那一段坏了（时间写成字符串）：当前版本照样能用
    let good = cache.write_body(tag, url, b"body").unwrap();
    let mut m = cache.manifest(tag, url).unwrap();
    m.current = Some(good.clone());
    m.candidate = Some(good.clone());
    cache.commit(&m).unwrap();
    let text = std::fs::read_to_string(&meta).unwrap();
    // 第二个 validated-at（候选的）改坏
    let at = text.rfind("validated-at: 0").unwrap();
    let broken = format!(
        "{}validated-at: soon{}",
        &text[..at],
        &text[at + "validated-at: 0".len()..]
    );
    std::fs::write(&meta, broken).unwrap();
    let m = cache.manifest(tag, url).unwrap();
    assert_eq!((m.current, m.candidate), (Some(good), None));
    #[cfg(unix)]
    {
        // 正文是符号链接：不跟随
        let outside = root.join("outside");
        std::fs::write(&outside, b"secret").unwrap();
        let v = Version {
            file: format!("{}-{}.yaml", key(tag, url), &sha256_hex(b"secret")[..16]),
            sha256: sha256_hex(b"secret"),
            etag: None,
            fetched_at: 0,
            validated_at: 0,
        };
        std::os::unix::fs::symlink(&outside, root.join(SUBDIR).join(&v.file)).unwrap();
        assert_eq!(cache.read(&v, 64).unwrap(), None);
        // rule-sets 本身是符号链接：打开失败
        let other = temp("link");
        std::fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(root.join(SUBDIR), other.join(SUBDIR)).unwrap();
        assert!(Cache::open(&other).is_err());
        std::fs::remove_dir_all(&other).unwrap();
    }
    std::fs::remove_dir_all(&root).unwrap();
}
