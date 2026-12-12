//! 每单位资源占多少堆内存：用计数分配器数内核分配了多少字节，除以连接数、映射数。
//! 给移动端定 `limits` 用（见 apple/bench/README.md），平时不跑：
//!
//! ```sh
//! cargo test --release --test footprint -- --ignored --nocapture --test-threads 1
//! ```
//!
//! 测的是堆上的字节数（malloc 分配出去的），不含 socket 在系统内核里的缓冲。64 KiB 的收包缓冲
//! 这类大块分配，真机上只有写过的页才算进 phys_footprint，所以真机上的占用会比这里小。
#![cfg(desktop)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use common::{echo, free_port, server, start};

struct Counting;

static HEAP: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        HEAP.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        HEAP.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        HEAP.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        HEAP.fetch_add(new as isize - layout.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn heap() -> isize {
    HEAP.load(Ordering::Relaxed)
}

/// 等一会儿让后台任务跑完（日志、回收），再读堆。
async fn settled() -> isize {
    tokio::time::sleep(Duration::from_millis(500)).await;
    heap()
}

fn report(what: &str, n: usize, before: isize, after: isize, client: isize) {
    let per = (after - before - client) as f64 / n as f64;
    println!(
        "{what}: {n} 个，内核堆增加 {} 字节，每个 {per:.0} 字节",
        after - before - client
    );
}

const N: usize = 500;

/// 接受连接，回一个字节，然后一直开着（读到关闭为止）。
async fn hold_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                stream.write_all(b"k").await.unwrap();
                let mut buf = [0u8; 64];
                while stream.read(&mut buf).await.unwrap_or(0) > 0 {}
            });
        }
    });
    addr
}

fn config(port: u16, rules: &str, fake: bool) -> String {
    let (extra_dns, dns_rules) = if fake {
        (
            ", { tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }",
            "\n  rules: [{ match: { purpose: client, qtype: [A] }, server: fake }]",
        )
    } else {
        ("", "")
    };
    format!(
        "dns:
  servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}{extra_dns}]{dns_rules}
  final: d
inbounds: [{{ tag: in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{rules}]
  final: direct
limits: {{ tcp-connections: 100000, udp-mappings: 100000, udp-channels: 100000, fake-ip: 100000 }}"
    )
}

/// 一条转发中的 TCP 连接：入站的 socket、出站的 socket、两个方向的转发缓冲、任务。
/// 客户端和服务器那一侧的分配不算（单独数出来减掉）。
#[tokio::test]
#[ignore]
async fn tcp_connection() {
    let target = hold_server().await;
    let port = free_port().await;
    let _instance = start(&config(
        port,
        &format!(
            "{{ match: {{ inbound: in }}, action: {{ type: override, target: '{target}' }} }}"
        ),
        false,
    ))
    .await;
    // 先连一条，让一次性的分配（日志、路由的缓存）发生在测量之前
    let mut warm = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    warm.read_exact(&mut [0u8; 1]).await.unwrap();

    let before = settled().await;
    let mut conns = Vec::with_capacity(N);
    for _ in 0..N {
        conns.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    for c in &mut conns {
        c.read_exact(&mut [0u8; 1]).await.unwrap();
    }
    let after = settled().await;
    // 服务器那边每条连接也有任务和 socket：同样的数量单独测一次
    let server_side = {
        let target = hold_server().await;
        let before = settled().await;
        let mut direct = Vec::with_capacity(N);
        for _ in 0..N {
            let mut s = TcpStream::connect(target).await.unwrap();
            s.read_exact(&mut [0u8; 1]).await.unwrap();
            direct.push(s);
        }
        let after = settled().await;
        // 这里包含了客户端 socket，所以减掉的时候不再单独减 client
        let cost = after - before;
        drop(direct);
        cost
    };
    report("TCP 连接（转发中，空闲）", N, before, after, server_side);
    drop(conns);
}

/// 一个 UDP 映射加一个通道：每个客户端 socket（源端口）发一个包到回显服务器。
/// 目标被 override 改写过，所以每个 flow 独占一个通道，和 fake-ip 的 flow 一样。
#[tokio::test]
#[ignore]
async fn udp_mapping_with_channel() {
    let target = server(echo).await;
    let port = free_port().await;
    let instance = start(&config(
        port,
        &format!(
            "{{ match: {{ inbound: in }}, action: {{ type: override, target: '{target}' }} }}"
        ),
        false,
    ))
    .await;
    let control = instance.control();
    let mut sockets = Vec::with_capacity(N);
    for _ in 0..N {
        sockets.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let warm = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    warm.send_to(b"x", ("127.0.0.1", port)).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), warm.recv(&mut [0u8; 16])).await;

    let before = settled().await;
    let stats0 = control.stats();
    // 回包不一定收得到：本机上内核的双栈 socket（[::]:0）可能分到和某个客户端（127.0.0.1:X）相同的端口，
    // 回包被更具体的客户端 socket 收走。这里只数映射和通道，不看回包
    for s in &sockets {
        s.send_to(b"x", ("127.0.0.1", port)).await.unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = settled().await;
    let stats = control.stats();
    let mappings = stats.udp_mappings - stats0.udp_mappings;
    let channels = stats.udp_channels - stats0.udp_channels;
    println!("新增映射 {mappings}，通道 {channels}");
    assert!(
        mappings > 0 && mappings == channels,
        "每个映射都要建好一个通道"
    );
    report("UDP 映射 + 独占通道", mappings, before, after, 0);
}

/// 被劫持的 DNS 查询各占一个映射（没有通道）；fake-ip 每个新域名记一条。
/// 映射空闲 10 秒后结束，剩下的是 fake-ip 的条目和会话里保留着的表容量。
#[tokio::test]
#[ignore]
async fn dns_mapping_and_fake_ip() {
    let port = free_port().await;
    let _instance = start(&config(
        port,
        "{ match: { inbound: in }, action: { type: hijack-dns } }",
        true,
    ))
    .await;
    let query = |i: usize| {
        let mut q = vec![(i >> 8) as u8, i as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in [format!("host{i}"), "example".into(), "com".into()] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    };
    let mut sockets = Vec::with_capacity(N);
    for _ in 0..N {
        sockets.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let before = settled().await;
    let mut buf = [0u8; 512];
    for (i, s) in sockets.iter().enumerate() {
        s.send_to(&query(i), ("127.0.0.1", port)).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), s.recv(&mut buf))
            .await
            .expect("等应答超时")
            .unwrap();
        assert!(n > 12 && buf[7] == 1, "要有一条假 IP 的回答");
    }
    let mapped = settled().await;
    tokio::time::sleep(Duration::from_secs(11)).await;
    let after = settled().await;
    report("劫持的 DNS 映射 + fake-ip 条目", N, before, mapped, 0);
    // 映射都结束后剩下的：fake-ip 条目，加上会话的映射表等保留着的容量，不全是 fake-ip
    report("映射结束后每个域名残留的堆", N, before, after, 0);
}
