use std::net::{IpAddr, Ipv4Addr};
use std::sync::Condvar;
use std::time::Instant;

use super::*;

/// 测试用的宿主：记下写出的包、恢复的通知。回调里不能 panic（跨不过 C 边界），只记录。
#[derive(Default)]
struct Recorder {
    state: Mutex<Recorded>,
    changed: Condvar,
}

#[derive(Default)]
struct Recorded {
    /// 写出的包和它的协议族。
    written: Vec<(Vec<u8>, i32)>,
    resumes: Vec<u64>,
    calls: usize,
}

impl Recorder {
    fn ctx(&self) -> *mut c_void {
        self as *const Self as *mut c_void
    }

    fn flow(&self) -> TunFlow {
        TunFlow {
            write: Some(record_write),
            resume: Some(record_resume),
            ctx: self.ctx(),
        }
    }

    /// 等到 `f` 有结果，最多 5 秒。
    fn wait<T>(&self, mut f: impl FnMut(&mut Recorded) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some(value) = f(&mut state) {
                return value;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "等不到回调");
            state = self.changed.wait_timeout(state, left).unwrap().0;
        }
    }

    fn calls(&self) -> usize {
        self.state.lock().unwrap().calls
    }
}

extern "C" fn record_write(ctx: *mut c_void, packets: *const Packet, count: usize) -> bool {
    // SAFETY: ctx 是测试里活着的 Recorder；packets 指向 count 个描述，回调期间有效
    let recorder = unsafe { &*(ctx as *const Recorder) };
    let packets = unsafe { std::slice::from_raw_parts(packets, count) };
    let mut state = recorder.state.lock().unwrap();
    state.calls += 1;
    for p in packets {
        // SAFETY: 同上
        let data = unsafe { std::slice::from_raw_parts(p.data, p.len) };
        state.written.push((data.to_vec(), p.family));
    }
    recorder.changed.notify_all();
    true
}

extern "C" fn record_resume(ctx: *mut c_void, pause_id: u64) {
    // SAFETY: 同 record_write
    let recorder = unsafe { &*(ctx as *const Recorder) };
    let mut state = recorder.state.lock().unwrap();
    state.calls += 1;
    state.resumes.push(pause_id);
    recorder.changed.notify_all();
}

fn take(s: *mut c_char) -> String {
    assert!(!s.is_null());
    let text = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_string();
    unsafe { super::super::scepter_string_free(s) };
    text
}

fn prepare(config: &str) -> *mut super::super::Prepared {
    let (prepared, dir) = prepare_in_dir(config);
    // 启动不再读文件
    std::fs::remove_dir_all(&dir).unwrap();
    prepared
}

fn prepare_in_dir(config: &str) -> (*mut super::super::Prepared, std::path::PathBuf) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("scepter-ffi-instance-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yaml"), config).unwrap();
    let root = CString::new(dir.to_str().unwrap()).unwrap();
    let mut err = ptr::null_mut();
    let inputs = unsafe {
        super::super::scepter_load(
            root.as_ptr(),
            root.as_ptr(),
            ptr::null(),
            ptr::null(),
            &mut err,
        )
    };
    assert!(!inputs.is_null(), "{}", take(err));
    let prepared = unsafe { super::super::scepter_prepare(inputs, ptr::null(), &mut err) };
    assert!(!prepared.is_null(), "{}", take(err));
    (prepared, dir)
}

extern "C" fn record_reload(ctx: *mut c_void, status: i32, digest: *const u8, msg: *const c_char) {
    let sender = ctx as *const std::sync::Mutex<Vec<(i32, bool, Option<String>)>>;
    let msg = (!msg.is_null()).then(|| {
        let msg = unsafe { CStr::from_ptr(msg) };
        msg.to_string_lossy().into_owned()
    });
    let mut calls = unsafe { &*sender }.lock().unwrap();
    calls.push((status, !digest.is_null(), msg));
}

fn packet(data: &[u8], family: i32) -> Packet {
    Packet {
        data: data.as_ptr(),
        len: data.len(),
        family,
    }
}

const CONFIG: &str = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: [{ tag: t, type: tun, address: [192.0.2.1/30] }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";

/// 参数不对时启动失败、不给数据面句柄；启动失败也取走了准备好的实例，网卡设置照样能读。找不到隧道的网卡时
/// 明确失败。NULL 的句柄停止、释放时什么都不做。
#[test]
fn start_bad_arguments() {
    let recorder = Recorder::default();
    let flow = recorder.flow();
    let mut err = ptr::null_mut();
    let mut port = ptr::dangling_mut::<Port>();
    let prepared = prepare(CONFIG);
    let start = |prepared, flow: *const TunFlow, port: *mut *mut Port, err: &mut *mut c_char| unsafe {
        scepter_start(prepared, flow, None, ptr::null_mut(), port, err)
    };
    assert!(start(prepared, ptr::null(), &mut port, &mut err).is_null());
    assert!(take(err).contains("flow 是 NULL"));
    assert!(port.is_null(), "失败时置成 NULL");
    assert!(start(prepared, &flow, &mut port, &mut err).is_null());
    assert!(take(err).contains("已经启动过"));
    // 启动失败也取走了内容：网卡设置照样能读（没写 mtu，是 NE 的默认值）
    let settings = take(unsafe { super::super::scepter_prepared_settings(prepared) });
    assert!(settings.contains("\"mtu\":4064"), "{settings}");
    unsafe { super::super::scepter_prepared_free(prepared) };

    let prepared = prepare(CONFIG);
    let half = TunFlow {
        write: None,
        ..recorder.flow()
    };
    assert!(start(prepared, &half, &mut port, &mut err).is_null());
    assert!(take(err).contains("write、resume"));
    unsafe { super::super::scepter_prepared_free(prepared) };

    let prepared = prepare(CONFIG);
    assert!(start(prepared, &flow, ptr::null_mut(), &mut err).is_null());
    assert!(take(err).contains("port 是 NULL"));
    unsafe { super::super::scepter_prepared_free(prepared) };

    // 192.0.2.1 不在任何网卡上：找不到隧道的网卡，不退回去绑所有网卡
    let prepared = prepare(CONFIG);
    assert!(start(prepared, &flow, &mut port, &mut err).is_null());
    assert!(take(err).contains("找不到"));
    assert!(port.is_null());
    unsafe { super::super::scepter_prepared_free(prepared) };
    assert_eq!(recorder.calls(), 0);

    assert!(start(ptr::null_mut(), &flow, &mut port, &mut err).is_null());
    assert!(take(err).contains("NULL"));
    unsafe { scepter_stop(ptr::null_mut()) };
    unsafe { super::super::scepter_prepared_free(ptr::null_mut()) };
}

/// 描述不对的包算接受了、丢掉；参数不对返回 INVALID；关闭后返回 CLOSED。
#[test]
fn tun_input_contract() {
    let recorder = Recorder::default();
    let port = Box::into_raw(Box::new(Port(scepter::TunPort::new(FlowHost {
        write: record_write,
        resume: record_resume,
        ctx: recorder.ctx() as usize,
    }))));
    let mut v4 = vec![0u8; 20];
    v4[0] = 0x45;
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    let packets = [
        packet(&v4, AF_INET),
        packet(&v6, AF_INET),
        Packet {
            data: ptr::null(),
            len: 20,
            family: AF_INET,
        },
        packet(&v4[..0], AF_INET),
        packet(&v6, AF_INET6),
    ];
    let input =
        |port, packets: *const Packet, count| unsafe { scepter_tun_input(port, packets, count) };
    assert_eq!(
        input(port, packets.as_ptr(), packets.len()),
        TunResult {
            accepted: 5,
            pause_id: 0,
            status: TUN_READY
        }
    );
    assert_eq!(unsafe { &*port }.0.stats().invalid, 3);
    assert_eq!(
        input(ptr::null_mut(), packets.as_ptr(), 1).status,
        TUN_INVALID
    );
    assert_eq!(input(port, ptr::null(), 1).status, TUN_INVALID);
    assert_eq!(
        input(port, ptr::null(), 0),
        TunResult {
            accepted: 0,
            pause_id: 0,
            status: TUN_READY
        }
    );
    unsafe { &*port }.0.close();
    assert_eq!(
        input(port, packets.as_ptr(), 1),
        TunResult {
            accepted: 0,
            pause_id: 0,
            status: TUN_CLOSED
        }
    );
    unsafe { scepter_tun_port_free(port) };
    unsafe { scepter_tun_port_free(ptr::null_mut()) };
    assert_eq!(recorder.calls(), 0);
}

/// 本机的一个局域网 IPv4 地址（有默认路由时）。
fn lan_ipv4() -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() => {
            Some(ip)
        }
        _ => None,
    }
}

/// 一个 IPv4 的 DNS 查询（问 example.com 的 A 记录），UDP 校验和不算（IPv4 允许）。
fn dns_query(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut dns = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    dns.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
    let udp_len = 8 + dns.len();
    let total = 20 + udp_len;
    let mut packet = vec![
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        0,
        0,
        0,
        64,
        17,
        0,
        0,
    ];
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&[0x13, 0x88, 0, 53, (udp_len >> 8) as u8, udp_len as u8, 0, 0]);
    packet.extend_from_slice(&dns);
    packet
}

/// 经 C 接口走一遍：交一大批包过了高水位、暂停，内核排空后带着同一个 id 通知继续；system-dns 的查询
/// 经写回调答回来；scepter_stats 里有包流的计数；停止后输入返回 CLOSED，不再回调。要一个真的网卡地址给
/// 系统协议栈的监听，没有时跳过。
#[test]
fn packet_flow_end_to_end() {
    let Some(ip) = lan_ipv4().filter(|ip| u32::from(*ip) & 0xffff != 0xfffe) else {
        eprintln!("跳过：没有可用的局域网地址");
        return;
    };
    let peer = Ipv4Addr::from(u32::from(ip) + 1);
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns = upstream.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = upstream.recv_from(&mut buf) {
            let mut answer = buf[..n].to_vec();
            answer[2] |= 0x80;
            answer[7] = 1;
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            let _ = upstream.send_to(&answer, from);
        }
    });
    let prepared = prepare(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: t, type: tun, system-dns: true, mtu: 1500, address: ['{ip}/16'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
    ));
    let recorder = Recorder::default();
    let flow = recorder.flow();
    let (mut port, mut err) = (ptr::null_mut(), ptr::null_mut());
    let instance =
        unsafe { scepter_start(prepared, &flow, None, ptr::null_mut(), &mut port, &mut err) };
    assert!(!instance.is_null(), "{}", take(err));
    unsafe { super::super::scepter_prepared_free(prepared) };

    // 256 个 2 KiB 的包（解析不出来，内核收下就丢）：正好放满，过了高水位
    let junk: Vec<Vec<u8>> = (0..256)
        .map(|_| {
            let mut p = vec![0u8; 2048];
            p[0] = 0x45;
            p
        })
        .collect();
    let packets: Vec<Packet> = junk.iter().map(|p| packet(p, AF_INET)).collect();
    let result = unsafe { scepter_tun_input(port, packets.as_ptr(), packets.len()) };
    assert_eq!(
        result,
        TunResult {
            accepted: 256,
            pause_id: 1,
            status: TUN_PAUSED
        }
    );
    recorder.wait(|r| (!r.resumes.is_empty()).then_some(()));
    assert_eq!(recorder.state.lock().unwrap().resumes, [1]);

    // 第一包的目标不可转发。等第二包的应答后，两包的统计都能读到。
    let filtered = dns_query(ip, Ipv4Addr::LOCALHOST);
    let query = dns_query(ip, peer);
    let batch = [packet(&filtered, AF_INET), packet(&query, AF_INET)];
    let result = unsafe { scepter_tun_input(port, batch.as_ptr(), batch.len()) };
    assert_eq!(result.status, TUN_READY);
    let (answer, family) = recorder.wait(|r| r.written.pop());
    assert_eq!(family, AF_INET);
    assert_eq!(
        (&answer[12..16], &answer[16..20]),
        (&peer.octets()[..], &ip.octets()[..])
    );
    assert!(answer.ends_with(&[127, 0, 0, 1]));

    let mut err = ptr::null_mut();
    let stats: serde_json::Value =
        serde_json::from_str(&take(unsafe { scepter_stats(instance, &mut err) })).unwrap();
    assert_eq!(stats["udp_tun_received"], 2);
    assert_eq!(stats["udp_tun_filtered"], 1);
    assert_eq!(stats["udp_socks_received"], 0);
    assert_eq!(stats["udp_hy2_datagram_pressure_rejects"], 0);
    assert_eq!(stats["udp_client_send_failures"], 0);
    let flow = &stats["packet_flow"];
    assert_eq!(
        (&flow["inputs"], &flow["input_packets"], &flow["pauses"]),
        (&2.into(), &258.into(), &1.into()),
        "{stats}"
    );
    assert_eq!(flow["queue_peak_packets"], 256);
    assert_eq!(
        (&flow["writes"], &flow["write_packets"]),
        (&1.into(), &1.into())
    );
    assert!(stats["udp_mappings"].is_u64(), "内核的计数还在");

    unsafe { scepter_stop(instance) };
    let calls = recorder.calls();
    let result = unsafe { scepter_tun_input(port, &packet(&query, AF_INET), 1) };
    assert_eq!(result.status, TUN_CLOSED);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(recorder.calls(), calls, "停止后不再回调");
    unsafe { scepter_tun_port_free(port) };
}

/// 重载：换上了给新的摘要；要重启的、出错的给原因，什么都没变；停止时还没做完的也通知，每次正好一次。
#[test]
fn reload_contract() {
    let Some(ip) = lan_ipv4() else {
        return eprintln!("没有局域网地址，跳过");
    };
    let config = |extra: &str, mtu: u32| {
        format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: t, type: tun, mtu: {mtu}, address: ['{ip}/16'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}
{extra}"
        )
    };
    let (prepared, dir) = prepare_in_dir(&config("", 1500));
    let recorder = Recorder::default();
    let flow = recorder.flow();
    let (mut port, mut err) = (ptr::null_mut(), ptr::null_mut());
    let instance =
        unsafe { scepter_start(prepared, &flow, None, ptr::null_mut(), &mut port, &mut err) };
    assert!(!instance.is_null(), "{}", take(err));
    unsafe { super::super::scepter_prepared_free(prepared) };

    let calls: std::sync::Mutex<Vec<(i32, bool, Option<String>)>> = Default::default();
    let reload = |text: &str| {
        std::fs::write(dir.join("config.yaml"), text).unwrap();
        let ctx = &calls as *const _ as *mut c_void;
        let mut err = ptr::null_mut();
        let accepted = unsafe { scepter_reload(instance, Some(record_reload), ctx, &mut err) };
        assert_eq!(accepted, 0);
    };
    let wait = |n: usize| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while calls.lock().unwrap().len() < n {
            assert!(Instant::now() < deadline, "等不到回调");
            std::thread::sleep(Duration::from_millis(5));
        }
        calls.lock().unwrap()[n - 1].clone()
    };
    let group = "groups: [{ tag: g, type: selector, members: [direct] }]";
    reload(&config(group, 1500));
    assert_eq!(wait(1), (RELOADED, true, None));
    let groups = take(unsafe { scepter_groups(instance, &mut err) });
    assert!(groups.contains("\"g\""), "{groups}");
    reload(&config("", 1400));
    let (status, digest, msg) = wait(2);
    assert_eq!((status, digest), (RELOAD_RESTART, false));
    assert!(msg.unwrap().contains("入站 t"));
    reload("坏的");
    let (status, digest, msg) = wait(3);
    assert_eq!((status, digest), (RELOAD_FAILED, false));
    assert!(msg.is_some());
    // 新加的规则集下载不了：不换
    reload(&config(
        "rule-sets: [{ tag: list, url: 'https://127.0.0.1:1/list.yaml' }]",
        1500,
    ));
    assert!(wait(4).2.unwrap().contains("规则集没有下载成：list"));

    reload(&config("", 1500));
    unsafe { scepter_stop(instance) };
    assert_eq!(calls.lock().unwrap().len(), 5, "停止返回之前都通知了");
    unsafe { scepter_tun_port_free(port) };
    std::fs::remove_dir_all(&dir).unwrap();
}
