#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把体检结果写成 美国AI专线 的节点白名单，并重启隧道使其生效

只改 [policy] 段的 server-tag-regex，不动任何 filter 规则 ——
因此不需要重建规则库，重启隧道即可生效。

用法：
  python3 apply_whitelist.py                       # 取前 6 个合格节点
  python3 apply_whitelist.py --top 4 --dry-run     # 只看会改成什么
  python3 apply_whitelist.py --report xxx.json
"""

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

CONF = (Path.home() / "Library/Group Containers/group.com.crossutility.quantumult-x"
        / "Documents/configuration/default.conf")
GROUP = "美国AI专线"
ICON = ("https://raw.githubusercontent.com/fmz200/wool_scripts/main/icons/apps/ChatGPT.png")


def restart_tunnel():
    out = subprocess.run(["scutil", "--nc", "list"], capture_output=True, text=True).stdout
    m = re.search(r"([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})", out)
    if not m:
        print("找不到 QX 隧道服务，跳过重启")
        return False
    svc = m.group(1)
    subprocess.run(["scutil", "--nc", "stop", svc], capture_output=True)
    time.sleep(2)
    subprocess.run(["scutil", "--nc", "start", svc], capture_output=True)
    time.sleep(6)
    st = subprocess.run(["scutil", "--nc", "status", svc], capture_output=True, text=True).stdout
    print("隧道状态:", st.splitlines()[0] if st else "?")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default="/tmp/node_audit_report.json")
    ap.add_argument("--top", type=int, default=6)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    rep = Path(args.report)
    if not rep.exists():
        sys.exit(f"找不到体检报告 {rep}，先跑 node_audit.py --json {rep}")

    rows = json.loads(rep.read_text(encoding="utf-8"))
    good = [r for r in rows if r.get("score")]
    good.sort(key=lambda r: r["delay"])

    if not good:
        sys.exit("没有合格节点，配置保持不变")

    picked = good[:args.top]
    pattern = "^(" + "|".join(re.escape(r["tag"]) for r in picked) + ")$"

    print(f"合格 {len(good)} 个，取前 {len(picked)} 个写进白名单：")
    for r in picked:
        print(f"  {r['delay']:>5}ms  {r['loc']}  {r['ip']:<16}  {r['tag']}")

    new_line = (f"url-latency-benchmark={GROUP}, server-tag-regex={pattern}, "
                f"check-interval=1800, tolerance=50, alive-checking=false, img-url={ICON}")

    if args.dry_run:
        print("\n[dry-run] 新策略行：\n" + new_line)
        return

    text = CONF.read_text(encoding="utf-8")
    lines = text.split("\n")
    idx = next((i for i, l in enumerate(lines) if l.startswith(f"url-latency-benchmark={GROUP},")), None)
    if idx is None:
        sys.exit(f"配置里找不到 {GROUP} 的策略行")

    bak = CONF.with_name(f"default.conf.bak-{datetime.now():%Y%m%d-%H%M%S}")
    bak.write_text(text, encoding="utf-8")
    print(f"\n已备份 -> {bak.name}")

    lines[idx] = new_line
    CONF.write_text("\n".join(lines), encoding="utf-8")
    print("策略行已更新")

    restart_tunnel()


if __name__ == "__main__":
    main()
