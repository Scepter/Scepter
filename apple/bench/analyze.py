#!/usr/bin/env python3
"""把 App 写的 bench-events.jsonl 和扩展写的 stats.jsonl 按时间对齐，算出每一步的资源用量。

用法：analyze.py <结果目录> [--json]
每一步输出：
  cpu%      这一步期间 NE 进程的 CPU 占用（100% = 一个核）
  mW        task_energy 的增量 / 时长（系统估计的 CPU 耗电）
  wake/s    把 CPU 从空闲叫醒的次数（idle wakeups）每秒
  fp        这一步期间 phys_footprint 的最大值，和这一步开始前的差
  峰值计数   内核各项名额这一步期间的最大值
  包流      窗口内的收发、暂停、丢包和每批包数，另列截至这一步的队列峰值
"""
import json
import sys
from pathlib import Path

MiB = 1 << 20
COUNTERS = ["tasks", "tcp_connections", "udp_mappings", "udp_flows", "udp_channels", "udp_buffer",
            "dns_inflight", "dns_cache", "fake_ip", "reverse_mapping"]
# 累计值，算这一步的增量
REJECTS = ["udp_mapping_rejects", "udp_flow_rejects", "udp_channel_rejects", "tcp_connection_rejects",
           "system_dns_rejects", "udp_buffer_rejects", "udp_reply_queue_rejects", "tcp_drop_wait_rejects"]
FLOW_COUNTERS = ("inputs", "input_packets", "invalid", "pauses", "paused_ms",
                 "writes", "write_packets", "write_failures")
FLOW_PEAKS = ("queue_peak_packets", "queue_peak_bytes")


def load(path):
    if not path.exists():
        sys.exit(f"没有 {path}")
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def plan_samples(stats, start):
    """采样比计划先启动。只留开始前五秒内最近的一条作基线，避免带入前一轮的进程。"""
    before = next((s for s in reversed(stats) if start - 5000 <= s["t"] <= start), None)
    return ([before] if before else []) + [s for s in stats if s["t"] > start]


def window(stats, start, end):
    """[start, end] 内的采样，再加上两端外面最近的各一个（算增量用）。"""
    before = [s for s in stats if s["t"] <= start]
    inside = [s for s in stats if start < s["t"] < end]
    after = [s for s in stats if s["t"] >= end]
    return (before[-1] if before else None), inside, (after[0] if after else None)


def delta(p0, p1, key):
    """累计值的增量；读不到（null、旧版本没有这个字段）时是 None。"""
    a, b = p0.get(key), p1.get(key)
    return None if a is None or b is None else b - a


def extreme(fn, samples, key):
    values = [s["process"].get(key) for s in samples]
    values = [v for v in values if v is not None]
    return fn(values) if values else None


def div(x, y):
    return None if x is None or not y else x / y


def packet_flow(samples):
    """按批次加权。峰值是内核启动以来的记录，不能作差得到单步峰值。"""
    flows = [s["kernel"].get("packet_flow") for s in samples]
    if not all(flows):
        return None
    # 同一进程内重新启动内核也会清零，跨轮的计数不能用。
    for prev, curr in zip(flows, flows[1:]):
        if any((d := delta(prev, curr, k)) is not None and d < 0 for k in FLOW_COUNTERS + FLOW_PEAKS):
            return None
    result = {k: delta(flows[0], flows[-1], k) for k in FLOW_COUNTERS}
    result.update({k: flows[-1].get(k) for k in FLOW_PEAKS})
    result["input_packets_per_batch"] = div(result["input_packets"], result["inputs"])
    result["write_packets_per_batch"] = div(result["write_packets"], result["writes"])
    return result


def summarize(stats, start, end):
    first, inside, last = window(stats, start, end)
    if first is None or last is None:
        return None
    samples = [first] + inside + [last]
    # 扩展重启、同一进程重建内核，都不能跨轮计算。
    if any(s.get("pid") != first.get("pid") or s.get("reader") != first.get("reader")
           for s in samples):
        return None
    if any((d := delta(a["kernel"], b["kernel"], "uptime_ms")) is not None and d < 0
           for a, b in zip(samples, samples[1:])):
        return None
    p0, p1 = first["process"], last["process"]
    # 累计值倒退说明两头不是同一个进程，这个窗口算不了
    if any((d := delta(p0, p1, k)) is not None and d < 0
           for k in ("cpu_user_us", "cpu_system_us", "energy_nj", "idle_wakeups", "interrupt_wakeups")):
        return None
    dt = (last["t"] - first["t"]) / 1000
    if dt <= 0:
        return None
    user = div(delta(p0, p1, "cpu_user_us"), 1e6)
    system = div(delta(p0, p1, "cpu_system_us"), 1e6)
    cpu = None if user is None or system is None else user + system
    energy = div(delta(p0, p1, "energy_nj"), 1e6)
    fp_max = extreme(max, samples, "footprint")
    fp0 = p0.get("footprint")
    # 旧版本的采样没有的字段不算（不当成 0）
    peak = {k: max(s["kernel"][k] for s in samples) for k in COUNTERS
            if all(k in s["kernel"] for s in samples)}
    rejects = {k: last["kernel"][k] - first["kernel"][k] for k in REJECTS
               if k in first["kernel"] and k in last["kernel"]}
    return {
        "seconds": dt,
        "cpu_pct": div(cpu, dt / 100),
        "cpu_s": cpu,
        "user_s": user,
        "sys_s": system,
        "mW": div(energy, dt),
        "mJ": energy,
        "idle_wake_s": div(delta(p0, p1, "idle_wakeups"), dt),
        "intr_wake_s": div(delta(p0, p1, "interrupt_wakeups"), dt),
        "fp_start_mib": div(fp0, MiB),
        "fp_max_mib": div(fp_max, MiB),
        "fp_delta_mib": None if fp_max is None or fp0 is None else (fp_max - fp0) / MiB,
        "fp_peak_mib": div(p1.get("footprint_peak"), MiB),
        "heap_max_mib": div(extreme(max, samples, "heap_in_use"), MiB),
        "limit_left_mib": div(extreme(min, samples, "limit_remaining"), MiB),
        "threads": extreme(max, samples, "threads"),
        "reader": first.get("reader"),
        "packet_flow": packet_flow(samples),
        "peak": peak,
        "rejects": {k: v for k, v in rejects.items() if v},
    }


def fmt(v, spec):
    """None 显示成 -。"""
    return "-" if v is None else format(v, spec)


def main():
    out = Path(sys.argv[1])
    events = load(out / "bench-events.jsonl")
    # 只看最后一轮（文件是追加的）；采样也只要这一轮开始之后的（之前的可能是上一个扩展进程的，不能跨进程做差）
    plans = [i for i, e in enumerate(events) if e["event"] == "plan"]
    if not plans:
        sys.exit("bench-events.jsonl 里没有开始过的一轮（App 没跑起来，或者计划没读到）")
    events = events[plans[-1]:]
    # 不经过隧道的基线（-novpn）没有扩展的采样，只输出 App 测到的结果
    tunnel = events[0].get("tunnel", True)
    if tunnel:
        stats = plan_samples(load(out / "stats.jsonl"), events[0]["t"])
        if not stats:
            # 照样输出 App 测到的结果，最后以非零状态退出
            print("!! stats.jsonl 里没有这一轮的采样（perf.json 没推送，或者扩展没写出来，看 scepter.log）", file=sys.stderr)
    else:
        stats = []
        print("== 不经过隧道的基线，没有扩展的用量", file=sys.stderr)
    if len({s.get("pid") for s in stats}) > 1:
        print("!! 这一轮里扩展进程换过，跨进程的步骤不算用量", file=sys.stderr)
    aborted = any(e["event"] == "aborted" for e in events)
    if aborted:
        print("!! 这一轮有步骤超时，之后的步骤没有跑（见 bench-events.jsonl）", file=sys.stderr)
    if not any(e["event"] == "done" for e in events):
        print("!! 这一轮还没跑完（或者 App 中途退出了），只分析已经结束的步骤", file=sys.stderr)
    starts = {}
    for e in events:
        if e["event"] == "start":
            if e["step"] in starts:
                sys.exit(f"步骤名 {e['step']} 重复了，没法对齐开始和结束")
            starts[e["step"]] = e
    rows = []
    for e in events:
        if e["event"] != "end":
            continue
        # 超时的步骤可能还有连接在跑，它的用量不可信
        timed_out = bool(e.get("timeout"))
        s = None if timed_out else summarize(stats, starts[e["step"]]["t"], e["t"])
        result = {k: v for k, v in e.items() if k not in ("event", "step", "t", "elapsed", "timeout")}
        rows.append({"step": e["step"], "result": result, "usage": s, "timeout": timed_out})
    if "--json" in sys.argv:
        print(json.dumps({"tunnel": tunnel, "aborted": aborted, "steps": rows}, ensure_ascii=False, indent=1))
        sys.exit(1 if tunnel and not stats else 0)
    for r in rows:
        u = r["usage"]
        res = " ".join(f"{k}={v:.4g}" if isinstance(v, float) else f"{k}={v}" for k, v in r["result"].items())
        print(f"== {r['step']}: {res}")
        if r["timeout"]:
            print("   (超时，作废)")
            continue
        if not u:
            if tunnel:
                print("   (没有对应的采样)")
            continue
        print(f"   cpu {fmt(u['cpu_pct'], '.1f')}%  {fmt(u['mW'], '.0f')} mW ({fmt(u['mJ'], '.0f')} mJ)  "
              f"idle-wake {fmt(u['idle_wake_s'], '.1f')}/s  "
              f"fp {fmt(u['fp_start_mib'], '.1f')}→{fmt(u['fp_max_mib'], '.1f')} MiB "
              f"(Δ{fmt(u['fp_delta_mib'], '+.2f')}, peak {fmt(u['fp_peak_mib'], '.1f')})  "
              f"heap {fmt(u['heap_max_mib'], '.1f')}  left {fmt(u['limit_left_mib'], '.0f')}  thr {fmt(u['threads'], 'd')}")
        bytes_ = r["result"].get("bytes")
        if bytes_:
            gb = bytes_ / 1e9
            print(f"   每 GB：user {fmt(div(u['user_s'], gb), '.2f')} s  sys {fmt(div(u['sys_s'], gb), '.2f')} s  "
                  f"{fmt(div(u['mJ'], gb), '.0f')} mJ")
        f = u["packet_flow"]
        if f:
            print(f"   包流 {u['reader'] or '-'}  "
                  f"输入 {fmt(f['input_packets'], 'd')} 包/{fmt(f['inputs'], 'd')} 批 "
                  f"({fmt(f['input_packets_per_batch'], '.2f')} 包/批)  "
                  f"写回 {fmt(f['write_packets'], 'd')} 包/{fmt(f['writes'], 'd')} 批 "
                  f"({fmt(f['write_packets_per_batch'], '.2f')} 包/批)")
            print(f"   暂停 {fmt(f['pauses'], 'd')} 次/{fmt(f['paused_ms'], 'd')} ms  "
                  f"非法 {fmt(f['invalid'], 'd')} 包  写失败 {fmt(f['write_failures'], 'd')} 包  "
                  f"累计队列峰值 {fmt(f['queue_peak_packets'], 'd')} 包/{fmt(f['queue_peak_bytes'], 'd')} B")
        print("   peak " + " ".join(f"{k}={v}" for k, v in u["peak"].items()))
        if u["rejects"]:
            print("   拒绝 " + " ".join(f"{k}={v}" for k, v in u["rejects"].items()))
    if tunnel and not stats:
        sys.exit(1)


if __name__ == "__main__":
    main()
