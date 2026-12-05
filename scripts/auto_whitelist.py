#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
美国AI专线 —— 节点白名单自动体检 / 自动摘除

做什么：
  1. 从订阅缓存里取出全部美国节点
  2. 用 mihomo 逐个实测：基础连通 → 出口地区是否 US → Google 是否认可该 IP
  3. 不合格的自动摘掉，合格的按延迟排序取前 N 个
  4. 写回 default.conf 的 [policy] 段（只改 server-tag-regex，不动规则库）
  5. 白名单有变化才重启隧道，并同步到 iPhone 副本

判定标准（三项全过才算合格）：
  - gstatic.com/generate_204 返回 204          （能连通）
  - chatgpt.com/cdn-cgi/trace 的 loc == US     （出口在美国）
  - aicode.googleapis.com fetchConfig 返回 401 （Google 认可该 IP 的地区）
    该接口 IP 合格返回 401 CREDENTIALS_MISSING，
    不合格返回 403 LOCATION_NOT_ELIGIBLE + detected_location

用法：
  python3 auto_whitelist.py                # 体检 + 自动改写 + 重启隧道
  python3 auto_whitelist.py --dry-run      # 只看结果，不改配置
  python3 auto_whitelist.py --no-restart   # 改配置但不重启隧道
  python3 auto_whitelist.py --top 4        # 最多保留 4 个节点
  python3 auto_whitelist.py --quiet        # 静默（给定时任务用）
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
from datetime import datetime
from pathlib import Path

HOME = Path.home()
BASE = HOME / "Library/Group Containers/group.com.crossutility.quantumult-x/Documents"
CONF = BASE / "configuration/default.conf"
SUBDIR = BASE / "remote_server_cache"
MIHOMO = Path(__file__).resolve().parent.parent / "bin" / "mihomo"
STATE = HOME / ".qx-node-health.json"
BLACKLIST_FILE = HOME / ".qx-node-blacklist.json"
LOG = HOME / "Library/Logs/qx-auto-whitelist.log"

GROUP = "美国AI专线"
ICON = "https://raw.githubusercontent.com/fmz200/wool_scripts/main/icons/apps/ChatGPT.png"
PROXY_PORT = 7898
API_PORT = 9091
API = f"http://127.0.0.1:{API_PORT}"
WORK = Path("/tmp/qx_auto_whitelist")

IPHONE_COPIES = [
    HOME / "Library/Mobile Documents/iCloud~com~crossutility~quantumult-x"
           "/Documents/Profiles/QuantumultX-iPhone-20261125.conf",
    HOME / "Desktop/QuantumultX-iPhone-20261125.conf",
]

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

US_HINTS = ("美国", "美西", "美东", "洛杉矶", "圣何塞", "西雅图", "纽约",
            "达拉斯", "芝加哥", "硅谷", "凤凰城", "迈阿密", "阿什本")
FAKE_HINTS = ("推荐换用", "您的客户端不支持", "已用", "剩余", "重置", "到期",
              "过期", "有效期", "套餐", "距离下次", "流量", "官网", "网址",
              "客服", "群组", "通知", "购买", "续费", "traffic", "expire", "remain")

MIN_KEEP = 3      # 合格节点少于这个数就放弃改写，避免把配置改废


def log(msg, quiet=False):
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}"
    if not quiet:
        print(line)
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


# ---------- 订阅解析 ----------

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
             f"external-controller: 127.0.0.1:{API_PORT}",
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


def curl_retry(url, timeout=12, method=None, data=None, tries=3):
    """网络层失败(code=0)才重试；拿到任何真实 HTTP 响应就立即返回"""
    last = (0, 0.0, "")
    for _ in range(tries):
        last = curl(url, timeout, method, data)
        if last[0] != 0:
            return last
    return last


def probe(idx, node):
    api("/proxies/PICK", "PUT", {"name": f"n{idx:03d}"})
    time.sleep(0.2)
    r = {"tag": node["tag"], "ip": "-", "loc": "-", "lat": None,
         "base": 0, "fetch": 0, "ok": False, "why": ""}

    c0, t0, _ = curl_retry("https://www.gstatic.com/generate_204", timeout=6, tries=3)
    r["base"] = c0
    if c0 != 204:
        r["why"] = f"连不通({c0})"
        return r
    r["lat"] = round(t0, 2)

    c1, _, body = curl_retry("https://chatgpt.com/cdn-cgi/trace", timeout=12, tries=2)
    kv = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
    r["ip"] = kv.get("ip", "?")
    r["loc"] = kv.get("loc", "?")

    c2, _, b2 = curl_retry("https://aicode.googleapis.com/v1alpha:fetchConfig", timeout=12, tries=3)
    r["fetch"] = c2
    ip_pass = (c2 == 401 and "CREDENTIALS_MISSING" in b2)

    if r["loc"] != "US":
        r["why"] = f"出口不是美国({r['loc']})"
    elif not ip_pass:
        r["why"] = f"Google 不认这个IP(fetch={c2})"
    else:
        r["ok"] = True
    return r


# ---------- 配置读写 ----------

def current_whitelist():
    text = CONF.read_text(encoding="utf-8", errors="ignore")
    m = re.search(rf"url-latency-benchmark={GROUP},\s*server-tag-regex=([^,\n]+)", text)
    if not m:
        return []
    pat = m.group(1).strip()
    if not (pat.startswith("^(") and pat.endswith(")$")):
        return []
    body = pat[2:-2]
    out = []
    for part in re.split(r"(?<!\\)\|", body):
        part = re.sub(r"\\(.)", r"\1", part)
        out.append(part)
    return out


def make_line(tags):
    pattern = "^(" + "|".join(re.escape(t) for t in tags) + ")$"
    return (f"url-latency-benchmark={GROUP}, server-tag-regex={pattern}, "
            f"check-interval=1800, tolerance=50, alive-checking=false, img-url={ICON}")


def write_conf(new_line, dry_run=False):
    text = CONF.read_text(encoding="utf-8")
    lines = text.split("\n")
    idx = next((i for i, l in enumerate(lines)
                if l.startswith(f"url-latency-benchmark={GROUP},")), None)
    if idx is None:
        sys.exit(f"配置里找不到 {GROUP} 的策略行")

    if dry_run:
        return None

    bak = CONF.with_name(f"default.conf.bak-{datetime.now():%Y%m%d-%H%M%S}")
    bak.write_text(text, encoding="utf-8")
    lines[idx] = new_line
    CONF.write_text("\n".join(lines), encoding="utf-8")
    return bak


def sync_iphone(new_line):
    done = []
    for p in IPHONE_COPIES:
        if not p.exists():
            continue
        try:
            text = p.read_text(encoding="utf-8")
            new, n = re.subn(
                rf"^url-latency-benchmark={GROUP},.*$", new_line, text,
                count=1, flags=re.MULTILINE)
            if n:
                p.write_text(new, encoding="utf-8")
                done.append(p.name)
        except Exception as e:
            log(f"同步 {p.name} 失败: {e}")
    return done


def restart_tunnel():
    out = subprocess.run(["scutil", "--nc", "list"], capture_output=True, text=True).stdout
    m = re.search(r"([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})", out)
    if not m:
        log("找不到 QX 隧道服务，跳过重启")
        return False
    svc = m.group(1)
    subprocess.run(["scutil", "--nc", "stop", svc], capture_output=True)
    time.sleep(2)
    subprocess.run(["scutil", "--nc", "start", svc], capture_output=True)
    time.sleep(6)
    st = subprocess.run(["scutil", "--nc", "status", svc], capture_output=True, text=True).stdout
    log("隧道状态: " + (st.splitlines()[0] if st else "?"))
    return True


def save_state(results, full=False):
    hist = load_state()
    for r in results:
        h = hist.get(r["tag"], {"fail_streak": 0, "ok_streak": 0, "last": ""})
        if r["ok"]:
            h["ok_streak"] = h.get("ok_streak", 0) + 1
            h["fail_streak"] = 0
        else:
            h["fail_streak"] = h.get("fail_streak", 0) + 1
            h["ok_streak"] = 0
        h["last"] = datetime.now().strftime("%Y-%m-%d %H:%M")
        h["last_ok"] = r["ok"]
        h["last_ip"] = r["ip"]
        h["last_why"] = r["why"]
        hist[r["tag"]] = h
    if full:
        hist["__last_full"] = time.time()
    STATE.write_text(json.dumps(hist, ensure_ascii=False, indent=2), encoding="utf-8")


def load_state():
    if STATE.exists():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def load_blacklist():
    """手动黑名单：~/.qx-node-blacklist.json 里是节点名数组"""
    if BLACKLIST_FILE.exists():
        try:
            return set(json.loads(BLACKLIST_FILE.read_text(encoding="utf-8")))
        except Exception:
            pass
    return set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=6)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-restart", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--full", action="store_true", help="不跳过历史已判死的节点")
    args = ap.parse_args()
    q = args.quiet

    log("=== 开始体检 ===", q)

    nodes = parse_nodes(find_sub())
    cand = [n for n in nodes
            if any(h in n["tag"] for h in US_HINTS)
            and not any(h in n["tag"].lower() for h in FAKE_HINTS)]
    if not cand:
        sys.exit("订阅里没有美国节点")

    black = load_blacklist()
    if black:
        excluded = [n["tag"] for n in cand if n["tag"] in black]
        cand = [n for n in cand if n["tag"] not in black]
        if excluded:
            log("手动黑名单排除: " + "、".join(excluded), q)

    # 当前白名单里的节点必须每次实测；历史连续失败 >=3 次的跳过，省时间
    keep_always = set(current_whitelist())
    hist = load_state()
    # 每 7 天强制全量复测一次，避免被跳过的死节点永远没机会恢复
    last_full = hist.get("__last_full", 0)
    force_full = args.full or (time.time() - last_full > 7 * 86400)
    if not force_full:
        skipped = [n["tag"] for n in cand
                   if n["tag"] not in keep_always
                   and hist.get(n["tag"], {}).get("fail_streak", 0) >= 2]
        if skipped:
            cand = [n for n in cand if n["tag"] not in skipped]
            log(f"跳过 {len(skipped)} 个历史已判死节点（--full 可强制全测）", q)


    WORK.mkdir(parents=True, exist_ok=True)
    cfg = WORK / "config.yaml"
    cfg.write_text(build_config(cand), encoding="utf-8")
    if not MIHOMO.exists():
        sys.exit(f"缺少 {MIHOMO}")

    proc = subprocess.Popen([str(MIHOMO), "-d", str(WORK), "-f", str(cfg)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = []
    try:
        if not wait_port(PROXY_PORT):
            sys.exit("mihomo 启动失败")
        for i, n in enumerate(cand):
            r = probe(i, n)
            results.append(r)
            log(f"{'✓' if r['ok'] else '✗'} {r['tag'][:32]:<32} "
                f"ip={r['ip']:<16} loc={r['loc']:<3} "
                f"lat={r['lat']} {r['why']}", q)
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    save_state(results, full=force_full)

    good = sorted([r for r in results if r["ok"]], key=lambda r: r["lat"] or 99)
    log(f"合格 {len(good)} / 检测 {len(results)}", q)

    if len(good) < MIN_KEEP:
        log(f"合格节点不足 {MIN_KEEP} 个，保留原白名单不动", q)
        return 0

    hist = load_state()
    old_tags = [t for t in current_whitelist() if t not in black]
    passed = {r["tag"]: r for r in good}

    # 1) 保留：本次合格，或仅失败一次（滞回，避免探测抖动误杀）
    keep = []
    for t in old_tags:
        if t in passed:
            keep.append(t)
        elif hist.get(t, {}).get("fail_streak", 0) <= 2:
            keep.append(t)          # 连续 3 次失败才真正摘除
        else:
            log(f"  摘除 {t}（连续失败 {hist[t]['fail_streak']} 次："
                f"{hist[t].get('last_why','')}）", q)

    # 2) 补位：不足 top 时，从本次合格且未在名单里的节点按延迟补齐
    for r in good:
        if len(keep) >= args.top:
            break
        if r["tag"] not in keep:
            keep.append(r["tag"])
            log(f"  补位 {r['tag']}（{r['lat']}s）", q)

    # 3) 按延迟排序，超出 top 的丢掉
    keep.sort(key=lambda t: passed[t]["lat"] if t in passed else 99)
    new_tags = keep[:args.top]

    log("白名单:", q)
    for t in new_tags:
        r = passed.get(t)
        log(f"   {r['lat'] if r else '?':>5}s  "
            f"{r['ip'] if r else '观察中':<16}  {t}", q)

    if sorted(new_tags) == sorted(old_tags):
        log("白名单无变化，无需重启", q)
        return 0

    removed = [t for t in old_tags if t not in new_tags]
    added = [t for t in new_tags if t not in old_tags]
    if removed:
        log("摘除: " + "、".join(removed), q)
    if added:
        log("新增: " + "、".join(added), q)

    line = make_line(new_tags)
    if args.dry_run:
        log("[dry-run] 新策略行:\n" + line, q)
        return 0

    bak = write_conf(line)
    log(f"已写入 default.conf（备份 {bak.name}）", q)

    synced = sync_iphone(line)
    if synced:
        log("已同步 iPhone 副本: " + "、".join(synced), q)

    if not args.no_restart:
        restart_tunnel()
    log("=== 完成 ===", q)
    return 0


if __name__ == "__main__":
    sys.exit(main())
