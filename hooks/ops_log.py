#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Claude Code PreToolUse 钩子：把每一步操作翻译成人话。

设计原则
--------
1. 只解释，不拦截。永不返回 permissionDecision，永不 exit 非 0，
   避免和 bash_audit.py 的拦截逻辑打架，也避免把工作流卡死。
2. 只报"会改变东西"的操作（写、删、联网、改系统）。纯读不报，减少噪音。
3. 每条都标出"能不能撤销"，撤销能力来自 snapshot.py 记录的最近快照。
4. 全量落盘到 $CLAUDE_HOOKS_DATA_DIR/ops-log/YYYY-MM-DD.jsonl
   （默认 ~/.claude/ops-log/），事后可查、可核对。
"""

import json
import os
import re
import sys
import time
from datetime import datetime

HOME = os.path.expanduser("~")
DATA_DIR = os.environ.get("CLAUDE_HOOKS_DATA_DIR") or os.path.join(HOME, ".claude")

# 复用 permission_router 的命令分析器做"只读"判定：
# 它能正确解析 cd 前缀、for/do 循环、$(...) 与重定向，
# 避免旧正则在 ".md 扩展名"、"cd 开头" 这类常见写法上误判成"改文件"。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import permission_router as _router
except Exception:
    _router = None
LOG_DIR = os.path.join(DATA_DIR, "ops-log")
STATE_FILE = os.path.join(LOG_DIR, "snapshot-state.json")

# ---------------------------------------------------------------- 快照状态

def load_snapshot_state(cwd):
    """返回 (是否有快照, 快照时间字符串)。只认当前项目的快照。"""
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            st = json.load(f)
    except Exception:
        return False, None
    try:
        same = os.path.normcase(os.path.normpath(st.get("project", ""))) == \
               os.path.normcase(os.path.normpath(cwd))
    except Exception:
        same = False
    if not same:
        return False, None
    return True, st.get("time")

# ---------------------------------------------------------------- 路径判定

def norm(p):
    return os.path.normcase(os.path.normpath(os.path.abspath(p)))

def inside(path, root):
    try:
        path, root = norm(path), norm(root)
        return os.path.commonpath([path, root]) == root
    except Exception:
        return False

def short_path(p, cwd, limit=58):
    """工作区内显示相对路径，区外显示完整路径。"""
    try:
        if inside(p, cwd):
            rel = os.path.relpath(p, cwd)
            s = rel
        else:
            s = p
    except Exception:
        s = p
    s = s.replace("\\", "/")
    return s if len(s) <= limit else "…" + s[-limit:]

# ---------------------------------------------------------------- 风险分级

READ_ONLY = re.compile(
    r"^\s*(ls|dir|cat|type|head|tail|less|more|wc|grep|rg|find|findstr|pwd|"
    r"echo|which|where|whoami|hostname|date|du|df|stat|file|tree|"
    r"git\s+(status|log|diff|show|branch|remote|blame|config\s+--get)|"
    r"node\s+-v|npm\s+(ls|list|view|outdated)|pip\s+(list|show)|"
    r"python\s+--version|code\s+--version|srt\s+--version)\b",
    re.IGNORECASE,
)

HARD_DELETE = re.compile(
    r"\brm\b|\bdel\b|\brmdir\b|\bRemove-Item\b|"
    r"\s-delete\b|\s-exec(dir)?\b|\s-ok(dir)?\b",
    re.IGNORECASE)
WRITE_FS = re.compile(
    r"\b(mv|cp|move|copy|mkdir|(?<![.\w])md\b|touch|chmod|chown|sed\s+-i|tee|truncate|"
    r"Set-Content|Add-Content|Out-File|New-Item|Copy-Item|Move-Item)\b"
    r"|>>?\s*[^\s|&]+"
    r"|\bgit\s+(commit|add|checkout|switch|merge|rebase|stash|apply|rm|mv|reset|clean|tag|cherry-pick)\b",
    re.IGNORECASE,
)
NET = re.compile(
    r"\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|ssh|scp|rsync|"
    r"npm\s+(i|install|ci|update)|pnpm\s+(i|add|install)|yarn\s+(add|install)|"
    r"pip\s+install|uv\s+(pip|add)|git\s+(clone|fetch|pull|push)|"
    r"winget|choco|scoop|docker)\b",
    re.IGNORECASE,
)
SYSTEM = re.compile(
    r"\b(reg\s+(add|delete|import)|schtasks|sc\s+(create|delete|config|stop|start)|"
    r"net\s+(user|localgroup)|setx|New-Service|Stop-Service|Start-Service|"
    r"Set-ExecutionPolicy|bcdedit|diskpart|format|mkfs|dd\s+if=|"
    r"shutdown|Restart-Computer|Stop-Computer)\b",
    re.IGNORECASE,
)
DANGEROUS = re.compile(
    r"rm\s+-[a-z]*[rf][a-z]*\s+(/|/\*|~|\*|C:\\|D:\\)|"
    r"git\s+reset\s+--hard|git\s+clean\s+-[a-z]*[fdx]|git\s+push\s+--force|"
    r"git\s+push\s+-f\b",
    re.IGNORECASE,
)

def classify_bash(cmd):
    c = cmd.strip()
    # 先过一遍严格命令分析器：整条链都只读就明确判"只读"
    # 反过来，它判定"不可读"时也不再让旧正则兜底说成只读（避免漏报）
    router_judged = False
    if _router is not None:
        try:
            ok, _why = _router.analyze(c)
            if ok:
                return "只读", "无需撤销", "无"
            router_judged = True
        except Exception:
            pass
    if DANGEROUS.search(c):
        return "删/改写", "需快照恢复", "高风险"
    if SYSTEM.search(c):
        return "改系统", "多半不可撤销", "高风险"
    if HARD_DELETE.search(c):
        return "删除", "需快照恢复", "中"
    if NET.search(c):
        return "联网", "可撤销（下载物可删）", "中"
    if WRITE_FS.search(c):
        return "改文件", "可撤销（有快照）", "低"
    if not router_judged and (READ_ONLY.match(c) or len(c) < 40):
        return "只读", "无需撤销", "无"
    return "执行", "视命令而定", "低"

def undo_text(kind, base, has_snap, snap_time):
    """撤销能力只有对"改动类"操作才有意义，联网/系统操作不套快照说辞。"""
    if kind == "只读":
        return "无需撤销"
    if kind in ("联网", "改系统", "执行"):
        return base
    if has_snap:
        return f"可从快照恢复（{snap_time} 那张）"
    return {
        "删除": "⚠ 无快照，删了就找不回",
        "删/改写": "⚠ 无快照，删了就找不回",
        "写文件": "⚠ 无快照，覆盖后找不回",
    }.get(kind, "⚠ 无快照，改动后找不回")


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return (f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}")
        n /= 1024.0
    return f"{n:.1f}TB"

# ---------------------------------------------------------------- 描述构造

def describe(tool, ti, cwd, has_snap, snap_time):
    undo_hint = f"有快照 {snap_time}" if has_snap else "无快照"

    if tool == "Bash":
        cmd = (ti.get("command") or "").strip()
        kind, undo, level = classify_bash(cmd)
        one = " ".join(cmd.split())
        if len(one) > 120:
            one = one[:117] + "…"
        return {
            "kind": kind,
            "action": one,
            "undo": undo_text(kind, undo, has_snap, snap_time),
            "level": level,
        }

    if tool == "Write":
        p = ti.get("file_path", "")
        content = ti.get("content") or ""
        lines = content.count("\n") + 1 if content else 0
        return {
            "kind": "写文件",
            "action": f"{short_path(p, cwd)}（{lines} 行，{human_size(len(content.encode('utf-8')))}）",
            "undo": undo_text("写文件", "", has_snap, snap_time),
            "level": "低" if inside(p, cwd) else "中",
        }

    if tool in ("Edit", "MultiEdit"):
        p = ti.get("file_path", "")
        n = len(ti.get("edits") or []) if tool == "MultiEdit" else 1
        return {
            "kind": "改文件",
            "action": f"{short_path(p, cwd)}（{n} 处替换）",
            "undo": undo_text("改文件", "", has_snap, snap_time),
            "level": "低" if inside(p, cwd) else "中",
        }

    if tool == "NotebookEdit":
        p = ti.get("notebook_path", "")
        return {
            "kind": "改笔记本",
            "action": short_path(p, cwd),
            "undo": undo_text("改笔记本", "", has_snap, snap_time),
            "level": "低" if inside(p, cwd) else "中",
        }

    return None

# ---------------------------------------------------------------- 主流程

def main():
    try:
        # 钩子模式下 stdout 是管道，按 UTF-8 输出 JSON；控制台运行时保留系统编码。
        if not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    raw = ""
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        sys.exit(0)

    tool = payload.get("tool_name") or ""
    ti = payload.get("tool_input") or {}
    cwd = payload.get("cwd") or os.getcwd()

    try:
        has_snap, snap_time = load_snapshot_state(cwd)
        d = describe(tool, ti, cwd, has_snap, snap_time)
        if not d:
            sys.exit(0)

        # ---- 落盘（无论是否显示都记；只读也记，只是不弹提示）
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            rec = {
                "ts": datetime.now().isoformat(timespec="seconds"),
                "session": payload.get("session_id", ""),
                "cwd": cwd,
                "tool": tool,
                "kind": d["kind"],
                "level": d["level"],
                "undo": d["undo"],
                "action": d["action"],
                "snapshot": snap_time,
            }
            if tool == "Bash":
                rec["raw"] = ti.get("command", "")
            path = os.path.join(LOG_DIR, time.strftime("%Y-%m-%d") + ".jsonl")
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass

        # 只读操作：落盘留痕，但不弹提示（原来会误判成"改文件"刷满屏）
        if d["kind"] == "只读":
            sys.exit(0)

        mark = {"删/改写": "[删]", "删除": "[删]", "改系统": "[系统]",
                "联网": "[联网]", "写文件": "[写]", "改文件": "[改]",
                "改笔记本": "[改]", "执行": "[跑]"}.get(d["kind"], "[操作]")

        msg = f"CC ▸ {mark} {d['action']}\n     撤销：{d['undo']}"
        if d["level"] == "高风险":
            msg = "⚠ " + msg

        print(json.dumps({"systemMessage": msg}, ensure_ascii=False))
    except Exception:
        pass

    sys.exit(0)

if __name__ == "__main__":
    main()
