#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
节点体检脚本 —— 筛出「干净 + 快速」的节点

干净的定义（三项全过才算）：
  1. 能连通（gstatic 204）
  2. ChatGPT 出口地区 = US，且 chatgpt.com 返回 200（不是 CF 拦截页）
  3. Claude API 返回 401（说明可达、未被区域封锁；403 视为被墙）

用法：
  python3 node_audit.py                    # 自动找 QX 最新订阅缓存
  python3 node_audit.py --sub <文件>        # 指定订阅文件
  python3 node_audit.py --only-us          # 只测美国节点
  python3 node_audit.py --json out.json    # 额外输出 JSON
"""

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

def _find_engine():
    here = Path(__file__).resolve().parent.parent / "bin" / "mihomo"
    for p in (here, Path("/tmp/mihomo")):
        if p.exists() and os.access(p, os.X_OK):
            return str(p)
    return str(here)


MIHOMO = _find_engine()
PROXY_PORT = 7899
API = "http://127.0.0.1:9090"
WORK = Path("/tmp/node_audit")

US_HINTS = ("美国", "美西", "美东", "洛杉矶", "圣何塞", "西雅图", "纽约",
            "达拉斯", "芝加哥", "硅谷", "凤凰城", "迈阿密", "阿什本")
FAKE_HINTS = ("推荐换用", "您的客户端不支持", "已用", "剩余", "重置", "到期",
              "过期", "有效期", "套餐", "距离下次", "流量", "官网", "网址",
              "客服", "群组", "通知", "购买", "续费", "traffic", "expire", "remain")


def find_sub():
    base = Path.home() / ("Library/Group Containers/group.com.crossutility.quantumult-x"
                          "/Documents/remote_server_cache")
    files = sorted(base.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not files:
        sys.exit("找不到订阅缓存，请用 --sub 指定")
    return files[0]


def parse_nodes(path):
    nodes = []
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("vless="):
            continue
        m = re.match(r"vless=([^:]+):(\d+),(.*)$", line)
        if not m:
            continue
        server, port, rest = m.group(1), int(m.group(2)), m.group(3)

        def field(key):
            mm = re.search(rf"{key}=([^,]+)", rest)
            return mm.group(1).strip() if mm else ""

        tag = rest.split("tag=")[-1].strip() if "tag=" in rest else server
        nodes.append({
            "tag": tag,
            "server": server,
            "port": port,
            "uuid": field("password"),
            "sni": field("obfs-host") or server,
            "path": field("obfs-uri") or "/",
            "tls": field("tls-verification").lower() != "true" or True,
        })
    return nodes


def build_config(nodes):
    lines = [
        f"mixed-port: {PROXY_PORT}",
        f"external-controller: 127.0.0.1:{API.rsplit(':', 1)[1]}",
        "allow-lan: false",
        "mode: rule",
        "log-level: silent",
        "proxies:",
    ]
    for i, n in enumerate(nodes):
        lines += [
            f"- name: n{i:03d}",
            "  type: vless",
            f"  server: {n['server']}",
            f"  port: {n['port']}",
            f"  uuid: {n['uuid']}",
            "  tls: true",
            f"  servername: {n['sni']}",
            "  skip-cert-verify: true",
            "  udp: true",
            "  network: ws",
            "  ws-opts:",
            f"    path: {n['path']}",
            "    headers:",
            f"      Host: {n['sni']}",
        ]
    lines += ["proxy-groups:", "- name: PICK", "  type: select", "  proxies:"]
    lines += [f"  - n{i:03d}" for i in range(len(nodes))]
    lines += ["rules:", "- MATCH,PICK"]
    return "\n".join(lines) + "\n"


def wait_port(port, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.3)
    return False


def api(path, method="GET", body=None, timeout=8):
    req = urllib.request.Request(API + path, method=method)
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode()
    return json.loads(raw) if raw.strip() else {}


def delay(name, url="https://www.gstatic.com/generate_204", timeout=5000):
    from urllib.parse import quote
    try:
        d = api(f"/proxies/{name}/delay?timeout={timeout}&url={quote(url, safe='')}", timeout=timeout / 1000 + 4)
        return d.get("delay")
    except Exception:
        return None


def curl(url, timeout=10, head=False, agent=None):
    cmd = ["curl", "-s", "-o", "/dev/null" if head else "-",
           "-m", str(timeout), "-x", f"http://127.0.0.1:{PROXY_PORT}",
           "-w", "\n%{http_code}|%{time_total}"]
    if agent:
        cmd += ["-A", agent]
    cmd.append(url)
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 4).stdout
        body, _, meta = out.rpartition("\n")
        code, _, secs = meta.partition("|")
        return int(code or 0), float(secs or 0), body
    except Exception:
        return 0, 0.0, ""


def probe(idx, node):
    name = f"n{idx:03d}"
    api("/proxies/PICK", "PUT", {"name": name})
    time.sleep(0.15)

    code, secs, _ = curl("https://www.gstatic.com/generate_204", timeout=8)
    if code != 204:
        return {**node, "alive": False, "reason": f"基础连通失败({code})"}

    code2, secs2, body = curl("https://chatgpt.com/cdn-cgi/trace", timeout=10,
                              agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
    kv = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
    loc, ip, colo = kv.get("loc", "?"), kv.get("ip", "?"), kv.get("colo", "?")

    code3, _, _ = curl("https://api.anthropic.com/v1/messages", timeout=10, head=True)
    code4, _, _ = curl("https://antigravity.google", timeout=10, head=True)

    clean = (code2 == 200 and loc == "US")
    # Claude API 对 GET 返回 405、无鉴权返回 401，都说明「可达且未被区域封锁」；
    # 403 才是被墙，0 是连接失败
    claude_ok = code3 in (401, 405)
    return {**node, "alive": True, "reason": "",
            "speed": round(secs, 2), "chatgpt_code": code2, "loc": loc,
            "ip": ip, "colo": colo, "claude_code": code3, "ag_code": code4,
            "clean": clean, "claude_ok": claude_ok,
            "score": clean and claude_ok}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sub")
    ap.add_argument("--only-us", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--limit", type=int, default=0, help="只测延迟最好的前 N 个")
    args = ap.parse_args()

    sub = Path(args.sub) if args.sub else find_sub()
    print(f"订阅文件: {sub}")

    nodes = parse_nodes(sub)
    real = [n for n in nodes if not any(h in n["tag"].lower() for h in FAKE_HINTS)]
    print(f"解析到 {len(nodes)} 个节点，剔除公告/假节点后 {len(real)} 个")

    if args.only_us:
        real = [n for n in real if any(h in n["tag"] for h in US_HINTS)]
        print(f"只看美国: {len(real)} 个")

    WORK.mkdir(parents=True, exist_ok=True)
    cfg = WORK / "config.yaml"
    cfg.write_text(build_config(real), encoding="utf-8")

    if not Path(MIHOMO).exists():
        sys.exit(f"缺少 {MIHOMO}")

    proc = subprocess.Popen([MIHOMO, "-d", str(WORK), "-f", str(cfg)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(PROXY_PORT):
            sys.exit("mihomo 启动失败")
        print("引擎就绪，开始测延迟 ...")

        for i, n in enumerate(real):
            n["delay"] = delay(f"n{i:03d}", timeout=8000)
            if not n["delay"]:
                n["delay"] = delay(f"n{i:03d}", timeout=8000)  # 冷握手失败重试一次

        alive = [(i, n) for i, n in enumerate(real) if n["delay"]]
        alive.sort(key=lambda x: x[1]["delay"])
        print(f"存活 {len(alive)} 个")
        if args.limit:
            alive = alive[:args.limit]

        print("开始 AI 可用性检测 ...")
        results = []
        for k, (i, n) in enumerate(alive, 1):
            r = probe(i, n)
            results.append(r)
            flag = "✓" if r.get("score") else "✗"
            print(f"  [{k}/{len(alive)}] {flag} {n['tag'][:34]:<34} "
                  f"delay={n['delay']}ms loc={r.get('loc','-')} "
                  f"gpt={r.get('chatgpt_code','-')} claude={r.get('claude_code','-')}")

    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    good = [r for r in results if r.get("score")]
    good.sort(key=lambda r: r["delay"])

    print("\n" + "=" * 78)
    print(f"合格节点 {len(good)} / 检测 {len(results)}")
    print("=" * 78)
    for r in good:
        print(f"  {r['delay']:>5}ms  {r['loc']}  {r['ip']:<16}  {r['tag']}")

    if good:
        pat = "|".join(re.escape(r["tag"]) for r in good)
        print("\n可直接粘贴到 美国AI专线 的 server-tag-regex：")
        print(f"^({pat})$")

    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n明细已写入 {args.json}")


if __name__ == "__main__":
    main()
