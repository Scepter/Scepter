use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// 记下回调的宿主：写出的每一批、每次恢复。`write_ok` 为 false 时报告写失败。
struct Recorder {
    batches: Mutex<Vec<Vec<Vec<u8>>>>,
    resumes: Mutex<Vec<u64>>,
    write_ok: bool,
}

impl Recorder {
    fn new() -> Arc<Self> {
        Arc::new(Recorder {
            batches: Mutex::default(),
            resumes: Mutex::default(),
            write_ok: true,
        })
    }
}

impl TunHost for Arc<Recorder> {
    fn write(&self, packets: &Packets<'_>) -> bool {
        let batch = packets.iter().map(<[u8]>::to_vec).collect();
        self.batches.lock().unwrap().push(batch);
        self.write_ok
    }

    fn resume(&self, pause_id: u64) {
        self.resumes.lock().unwrap().push(pause_id);
    }
}

fn packets(n: usize, len: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| vec![i as u8; len]).collect()
}

fn input(port: &TunPort, packets: &[Vec<u8>]) -> TunInput {
    port.input(packets.iter().map(|p| Some(&p[..])))
}

fn drain(device: &PortDevice, n: usize) {
    let mut buf = vec![0; MAX_PACKET];
    for _ in 0..n {
        device.try_recv(&mut buf).unwrap();
    }
}

/// 按包数：过了高水位暂停，排空到低水位时用同一个 id 通知一次；再过高水位是新的 id。
#[test]
fn pauses_and_resumes_by_packets() {
    let host = Recorder::new();
    let port = TunPort::new(host.clone());
    let device = PortDevice::new(port.clone());
    let ready = TunInput {
        accepted: 100,
        status: TunStatus::Ready,
    };
    assert_eq!(input(&port, &packets(100, 100)), ready);
    let paused = input(&port, &packets(100, 100));
    assert_eq!(
        paused,
        TunInput {
            accepted: 100,
            status: TunStatus::Paused(1)
        }
    );
    // 暂停中又交了（宿主不该这样，但不能乱）：同一个 id
    assert_eq!(input(&port, &packets(1, 100)).status, TunStatus::Paused(1));
    // 201 个，排到 65 个还不到低水位
    drain(&device, 136);
    assert!(host.resumes.lock().unwrap().is_empty());
    drain(&device, 1);
    assert_eq!(*host.resumes.lock().unwrap(), [1]);
    drain(&device, 64);
    assert_eq!(*host.resumes.lock().unwrap(), [1], "每个 id 只通知一次");
    assert_eq!(
        device.try_recv(&mut [0; 100]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(input(&port, &packets(200, 10)).status, TunStatus::Paused(2));
}

/// 按字节：放不下的尾部不接受；最大的包进空队列一定放得下。
#[test]
fn byte_limit_leaves_a_tail() {
    let port = TunPort::new(Recorder::new());
    let device = PortDevice::new(port.clone());
    // 60 KiB 一个，放得下 8 个
    let big = packets(10, 60 << 10);
    assert_eq!(
        input(&port, &big),
        TunInput {
            accepted: 8,
            status: TunStatus::Paused(1)
        }
    );
    drain(&device, 8);
    let largest = packets(1, MAX_PACKET);
    assert_eq!(input(&port, &largest).accepted, 1);
    let mut buf = vec![0; MAX_PACKET];
    assert_eq!(device.try_recv(&mut buf).unwrap(), MAX_PACKET);
}

/// 非法的包算接受了、丢掉、计数，后面的照收。
#[test]
fn invalid_packets_are_consumed() {
    let port = TunPort::new(Recorder::new());
    let device = PortDevice::new(port.clone());
    let too_long = vec![0; MAX_PACKET + 1];
    let result = port.input([None, Some(&[][..]), Some(&too_long[..]), Some(&[0x45][..])]);
    assert_eq!(
        result,
        TunInput {
            accepted: 4,
            status: TunStatus::Ready
        }
    );
    assert_eq!(port.stats().invalid, 3);
    let mut buf = [0; 16];
    assert_eq!(device.try_recv(&mut buf).unwrap(), 1);
    assert_eq!(buf[0], 0x45);
}

/// 写出的包一轮交一次，攒满一批先交；宿主说没写成的按丢包算。
#[test]
fn output_in_batches() {
    let host = Recorder::new();
    let port = TunPort::new(host.clone());
    let device = PortDevice::new(port.clone());
    for p in packets(3, 20) {
        assert_eq!(block_on(device.send(&p)).unwrap(), 20);
    }
    assert!(host.batches.lock().unwrap().is_empty(), "一轮结束才交");
    assert_eq!(device.flush(), 0);
    assert_eq!(*host.batches.lock().unwrap(), [packets(3, 20)]);
    assert_eq!(device.flush(), 0);
    assert_eq!(host.batches.lock().unwrap().len(), 1, "没有包就不交");

    for p in packets(BATCH_PACKETS + 1, 10) {
        block_on(device.send(&p)).unwrap();
    }
    assert_eq!(host.batches.lock().unwrap()[1].len(), BATCH_PACKETS);
    device.flush();
    assert_eq!(
        host.batches.lock().unwrap()[2],
        [vec![BATCH_PACKETS as u8; 10]]
    );
    assert!(block_on(device.send(&[])).is_err());

    let failing = Arc::new(Recorder {
        batches: Mutex::default(),
        resumes: Mutex::default(),
        write_ok: false,
    });
    let device = PortDevice::new(TunPort::new(failing));
    for p in packets(2, 10) {
        block_on(device.send(&p)).unwrap();
    }
    assert_eq!(device.flush(), 2);
    assert_eq!(device.flush(), 0);
}

/// 计数：交进来的批数、进了队列的包数、非法包，暂停的次数和时长，队列的峰值，写回的批数、包数和没写成的包数。
#[test]
fn stats() {
    let host = Recorder::new();
    let port = TunPort::new(host.clone());
    let device = PortDevice::new(port.clone());
    input(&port, &packets(100, 100));
    assert_eq!(input(&port, &packets(100, 50)).status, TunStatus::Paused(1));
    port.input([None]);
    port.input([]);
    std::thread::sleep(Duration::from_millis(20));
    drain(&device, 200);
    for p in packets(BATCH_PACKETS + 1, 10) {
        block_on(device.send(&p)).unwrap();
    }
    device.flush();
    let stats = port.stats();
    assert!(stats.paused_ms >= 20, "{stats:?}");
    assert_eq!(
        stats,
        PacketFlowStats {
            inputs: 3,
            input_packets: 200,
            invalid: 1,
            pauses: 1,
            paused_ms: stats.paused_ms,
            queue_peak_packets: 200,
            queue_peak_bytes: 15_000,
            writes: 2,
            write_packets: BATCH_PACKETS as u64 + 1,
            write_failures: 0,
        }
    );
    // 恢复之后不再算暂停的时间
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(port.stats().paused_ms, stats.paused_ms);

    let failing = Arc::new(Recorder {
        batches: Mutex::default(),
        resumes: Mutex::default(),
        write_ok: false,
    });
    let port = TunPort::new(failing);
    let device = PortDevice::new(port.clone());
    for p in packets(2, 10) {
        block_on(device.send(&p)).unwrap();
    }
    assert_eq!(device.flush(), 2);
    let stats = port.stats();
    assert_eq!(
        (stats.writes, stats.write_packets, stats.write_failures),
        (1, 2, 2)
    );
    // 关闭之后丢掉的不算
    block_on(device.send(&[0x45; 20])).unwrap();
    port.close();
    device.flush();
    assert_eq!(port.stats().writes, 1);
}

/// 关闭后：输入返回 Closed，排着的包丢掉，写出的包不再交给宿主（直接丢掉，正在停止不算出错），也不再通知恢复。
#[test]
fn no_callbacks_after_close() {
    let host = Recorder::new();
    let port = TunPort::new(host.clone());
    let device = PortDevice::new(port.clone());
    assert!(matches!(
        input(&port, &packets(200, 10)).status,
        TunStatus::Paused(_)
    ));
    block_on(device.send(&[0x45; 20])).unwrap();
    port.close();
    port.close();
    assert_eq!(
        input(&port, &packets(1, 10)),
        TunInput {
            accepted: 0,
            status: TunStatus::Closed
        }
    );
    assert_eq!(
        device.try_recv(&mut [0; 16]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(device.flush(), 0);
    assert!(host.batches.lock().unwrap().is_empty());
    assert!(host.resumes.lock().unwrap().is_empty());
}

/// 宿主的写阻塞在回调里：关闭要等它返回，之后不再回调。
#[test]
fn close_waits_for_callback() {
    struct Blocking {
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
        calls: AtomicU64,
    }
    impl TunHost for Arc<Blocking> {
        fn write(&self, _: &Packets<'_>) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
            true
        }
        fn resume(&self, _: u64) {}
    }
    let (entered, entered_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let host = Arc::new(Blocking {
        entered,
        release: Mutex::new(release_rx),
        calls: AtomicU64::new(0),
    });
    let port = TunPort::new(host.clone());
    let device = Arc::new(PortDevice::new(port.clone()));
    block_on(device.send(&[0x45; 20])).unwrap();
    let writer = {
        let device = device.clone();
        std::thread::spawn(move || device.flush())
    };
    entered_rx.recv().unwrap();
    let (closed_tx, closed) = mpsc::channel();
    let closer = {
        let port = port.clone();
        std::thread::spawn(move || {
            port.close();
            closed_tx.send(()).unwrap();
        })
    };
    assert!(
        closed.recv_timeout(Duration::from_millis(200)).is_err(),
        "回调还在执行，关闭要等它"
    );
    release.send(()).unwrap();
    closed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(writer.join().unwrap(), 0);
    closer.join().unwrap();
    block_on(device.send(&[0x45; 20])).unwrap();
    assert_eq!(device.flush(), 0);
    assert_eq!(host.calls.load(Ordering::SeqCst), 1, "关闭后不再回调");
}

/// 收包循环等着的时候来了包：被唤醒。
#[tokio::test]
async fn input_wakes_the_reader() {
    let port = TunPort::new(Recorder::new());
    let device = PortDevice::new(port.clone());
    let waiting = tokio::spawn({
        let port = port.clone();
        async move { port.readable().await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!waiting.is_finished());
    input(&port, &packets(1, 10));
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), device.readable())
        .await
        .unwrap()
        .unwrap();
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}
