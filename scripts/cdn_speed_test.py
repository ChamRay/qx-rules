#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CDN 实测带宽对比 —— 找出对某个视频 CDN 最快的节点

用法：
  python3 cdn_speed_test.py <目标URL> [--top 10] [--workers 8]

流程：
  1. 解析 QX 订阅里的节点
  2. 起 mihomo，并发测延迟，排除死节点
  3. 取延迟最好的前 N 个，逐个实测目标 URL 的下载速度
  4. 按速度排序输出
"""

import argparse
import importlib.util
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("na", HERE / "node_audit.py")
na = importlib.util.module_from_spec(spec)
spec.loader.exec_module(na)


def speed_test(name, url, timeout=15):
    """切换节点后下载目标 URL，返回 (code, bytes, seconds, B/s)"""
    try:
        na.api("/proxies/PICK", "PUT", {"name": name})
    except Exception:
        return 0, 0, 0.0, 0.0
    time.sleep(0.12)
    cmd = ["curl", "-s", "-o", "/dev/null", "-m", str(timeout),
           "-x", f"http://127.0.0.1:{na.PROXY_PORT}",
           "-w", "%{http_code}|%{size_download}|%{time_total}|%{speed_download}",
           url]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout + 6).stdout.strip()
        code, size, secs, spd = out.split("|")
        return int(code), int(size), float(secs), float(spd)
    except Exception:
        return 0, 0, 0.0, 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--top", type=int, default=10, help="取延迟最好的前 N 个测下载")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=15)
    args = ap.parse_args()

    sub = na.find_sub()
    nodes = na.parse_nodes(sub)
    if not nodes:
        sys.exit("未解析到节点")
    print(f"订阅: {sub.name}  节点数: {len(nodes)}")

    cfg = na.WORK / "speed_cfg.yaml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(na.build_config(nodes), encoding="utf-8")

    # 清掉可能残留的引擎
    subprocess.run(["pkill", "-f", "mihomo"], capture_output=True)
    time.sleep(1)

    proc = subprocess.Popen([na.MIHOMO, "-f", str(cfg), "-d", str(na.WORK)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not na.wait_port(na.PROXY_PORT, timeout=20):
        proc.kill()
        sys.exit("mihomo 启动失败")

    try:
        print(f"并发测延迟（{args.workers} 线程）...")
        alive = []
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {ex.submit(na.delay, f"n{i:03d}"): i for i in range(len(nodes))}
            for fut in as_completed(futs):
                i = futs[fut]
                try:
                    d = fut.result()
                except Exception:
                    d = None
                if d:
                    alive.append((d, i, nodes[i]["tag"]))
        alive.sort()
        print(f"存活 {len(alive)} / {len(nodes)}")

        cand = alive[:args.top]
        print(f"\n实测下载速度（前 {len(cand)} 个节点，超时 {args.timeout}s）")
        print(f"{'延迟':>7}  {'速度':>12}  {'大小':>10}  {'耗时':>7}  节点")
        print("-" * 92)

        rows = []
        for d, i, tag in cand:
            code, size, secs, spd = speed_test(f"n{i:03d}", args.url, args.timeout)
            kbps = spd / 1024
            mark = "" if code == 200 else f"  [HTTP {code}]"
            print(f"{d:>6}ms  {kbps:>9.0f} KB/s  {size/1024:>8.0f} KB  {secs:>6.2f}s  {tag}{mark}")
            rows.append((spd, d, tag, code, size))

        rows.sort(reverse=True)
        print("\n=== 速度排名 ===")
        for spd, d, tag, code, size in rows[:8]:
            print(f"  {spd/1024:>8.0f} KB/s ({spd*8/1e6:>5.2f} Mbps)  {tag}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
