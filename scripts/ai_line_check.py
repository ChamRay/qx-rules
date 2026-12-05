#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
美国AI专线 白名单节点逐个体检

对每个节点测：
  1. 基础连通 (gstatic 204)
  2. 出口 IP / 地区 (chatgpt cdn-cgi/trace)
  3. cloudaicompanion.googleapis.com 可达性 + 是否返回 UNSUPPORTED_LOCATION
  4. antigravity.google 可达性

用法:
  python3 ai_line_check.py              # 用 default.conf 里 美国AI专线 的白名单
  python3 ai_line_check.py --all-us     # 测全部美国节点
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

CONF = Path.home() / ("Library/Group Containers/group.com.crossutility.quantumult-x"
                      "/Documents/configuration/default.conf")
SUBDIR = Path.home() / ("Library/Group Containers/group.com.crossutility.quantumult-x"
                        "/Documents/remote_server_cache")
MIHOMO = Path(__file__).resolve().parent.parent / "bin" / "mihomo"
PROXY_PORT = 7898
API = "http://127.0.0.1:9091"
WORK = Path("/tmp/ai_line_check")

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def whitelist_tags():
    """从 default.conf 的 美国AI专线 取 server-tag-regex，反解成节点名集合"""
    text = CONF.read_text(encoding="utf-8", errors="ignore")
    m = re.search(r"url-latency-benchmark=美国AI专线,\s*server-tag-regex=([^,\n]+)", text)
    if not m:
        return None
    pat = m.group(1).strip()
    if not pat.startswith("^("):
        return None
    body = pat[2:].rstrip("$").rstrip(")")
    names = []
    for part in body.split("|"):
        part = part.replace("\\-", "-").replace("\\ ", " ").replace("\\|", "|")
        part = part.replace("\\.", ".").replace("\\(", "(").replace("\\)", ")")
        names.append(part)
    return names


def find_sub():
    files = sorted(SUBDIR.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not files:
        sys.exit("找不到订阅缓存")
    return files[0]


def parse_nodes(path):
    nodes = []
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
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
            "tag": tag, "server": server, "port": port,
            "uuid": field("password"),
            "sni": field("obfs-host") or server,
            "path": field("obfs-uri") or "/",
        })
    return nodes


def build_config(nodes):
    lines = [f"mixed-port: {PROXY_PORT}",
             f"external-controller: 127.0.0.1:{API.rsplit(':', 1)[1]}",
             "allow-lan: false", "mode: rule", "log-level: silent", "proxies:"]
    for i, n in enumerate(nodes):
        lines += [f"- name: n{i:03d}", "  type: vless",
                  f"  server: {n['server']}", f"  port: {n['port']}",
                  f"  uuid: {n['uuid']}", "  tls: true",
                  f"  servername: {n['sni']}", "  skip-cert-verify: true",
                  "  udp: true", "  network: ws", "  ws-opts:",
                  f"    path: {n['path']}", "    headers:", f"      Host: {n['sni']}"]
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


def curl(url, timeout=12, method=None, data=None):
    cmd = ["curl", "-s", "-m", str(timeout), "-x", f"http://127.0.0.1:{PROXY_PORT}",
           "-A", UA, "-w", "\n%{http_code}|%{time_total}"]
    if method:
        cmd += ["-X", method]
    if data:
        cmd += ["-H", "Content-Type: application/json", "-d", data]
    cmd.append(url)
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5).stdout
        body, _, meta = out.rpartition("\n")
        code, _, secs = meta.partition("|")
        return int(code or 0), float(secs or 0), body
    except Exception:
        return 0, 0.0, ""


def probe(idx, node):
    api("/proxies/PICK", "PUT", {"name": f"n{idx:03d}"})
    time.sleep(0.2)
    r = {"tag": node["tag"], "server": node["server"]}

    c0, t0, _ = curl("https://www.gstatic.com/generate_204", timeout=10)
    r["base"] = c0
    r["lat"] = round(t0, 2)
    if c0 != 204:
        r["ok"] = False
        return r

    c1, _, body = curl("https://chatgpt.com/cdn-cgi/trace", timeout=12)
    kv = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
    r["ip"] = kv.get("ip", "?")
    r["loc"] = kv.get("loc", "?")

    # Google 的区域检查端点：未登录时正常应是 401/404，UNSUPPORTED_LOCATION 会出现 403
    c2, _, b2 = curl("https://cloudaicompanion.googleapis.com/v1internal:loadCodeAssist",
                     timeout=12, method="POST", data="{}")
    r["lca_code"] = c2
    r["unsupported"] = "UNSUPPORTED_LOCATION" in b2
    r["body_head"] = b2[:160].replace("\n", " ")

    c3, _, _ = curl("https://antigravity.google", timeout=12)
    r["ag_code"] = c3

    # 官方探针：IP 合格 -> 401 CREDENTIALS_MISSING；IP 不合格 -> 403 LOCATION_NOT_ELIGIBLE
    c4, _, b4 = curl("https://aicode.googleapis.com/v1alpha:fetchConfig", timeout=12)
    r["fetch_code"] = c4
    r["ip_pass"] = (c4 == 401 and "CREDENTIALS_MISSING" in b4)

    r["ok"] = (r["loc"] == "US")
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--all-us", action="store_true")
    ap.add_argument("--tags", help="逗号分隔的节点名，直接指定要测的节点")
    args = ap.parse_args()

    if args.tags:
        tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    else:
        tags = None if args.all_us else whitelist_tags()
    if tags:
        print(f"白名单节点 {len(tags)} 个:")
        for t in tags:
            print("  -", t)
    else:
        print("未取到白名单，改为测全部美国节点")

    sub = find_sub()
    nodes = parse_nodes(sub)
    if tags:
        want = [n for n in nodes if n["tag"] in tags]
        missing = [t for t in tags if t not in {n["tag"] for n in nodes}]
        if missing:
            print("\n⚠ 订阅里找不到这些白名单节点（名字可能变了）:")
            for t in missing:
                print("  -", t)
    else:
        US = ("美国", "洛杉矶", "圣何塞")
        want = [n for n in nodes if any(h in n["tag"] for h in US)]

    print(f"\n准备测 {len(want)} 个节点\n")
    WORK.mkdir(parents=True, exist_ok=True)
    cfg = WORK / "config.yaml"
    cfg.write_text(build_config(want), encoding="utf-8")

    if not MIHOMO.exists():
        sys.exit(f"缺少 {MIHOMO}")

    proc = subprocess.Popen([str(MIHOMO), "-d", str(WORK), "-f", str(cfg)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = []
    try:
        if not wait_port(PROXY_PORT):
            sys.exit("mihomo 启动失败")
        for i, n in enumerate(want):
            r = probe(i, n)
            results.append(r)
            flag = "✓" if r.get("ok") else "✗"
            print(f"{flag} {r['tag'][:30]:<30} ip={r.get('ip','-'):<16} "
                  f"loc={r.get('loc','-'):<3} lca={r.get('lca_code','-'):<4} "
                  f"ag={r.get('ag_code','-'):<4} lat={r.get('lat','-')}s")
            if r.get("unsupported"):
                print(f"    ⚠ UNSUPPORTED_LOCATION! {r.get('body_head','')}")
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    ok = [r for r in results if r.get("ok")]
    print("\n" + "=" * 70)
    print(f"出口为美国的节点 {len(ok)} / {len(results)}")
    for r in ok:
        print(f"  {r['ip']:<16} {r['tag']}")
    out = WORK / "result.json"
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n明细: {out}")


if __name__ == "__main__":
    main()
