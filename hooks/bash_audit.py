#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude Code PreToolUse 钩子：Bash 命令审计 + 危险模式拦截

设计原则（重要）：
  1. 永远记录 —— 每条命令都写进 bash-audit.log，不管放不放行。
     日志不允许静默，这是审计基线。
  2. 最小干预 —— 只拦"几乎不可能是善意"的模式，其余一律 exit 0
     也就是"我不表态"，交回 Claude Code 正常权限流程。
  3. 被拦的命令只 deny，不擅自改写（updatedInput 有风险，不用）。

退出码语义：
  exit 0 + 无输出  -> 不表态，落回正常权限流程
  exit 0 + JSON    -> permissionDecision 决定放行/拒绝
  exit 2           -> 硬阻断（本脚本不用，改用 JSON deny，理由可回传给模型）

日志写入 $CLAUDE_HOOKS_DATA_DIR/bash-audit.log
（默认 ~/.claude/bash-audit.log），每条命令都记，不静默。
"""

import json
import os
import re
import sys
from datetime import datetime

HOME = os.path.expanduser("~")
DATA_DIR = os.environ.get("CLAUDE_HOOKS_DATA_DIR") or os.path.join(HOME, ".claude")
LOG_PATH = os.path.join(DATA_DIR, "bash-audit.log")

# ---------------------------------------------------------------------------
# 危险模式：命中即 deny
# 原则：宁可漏，不可误杀。"几乎不可能是善意操作"才进这个表。
# ---------------------------------------------------------------------------
DANGEROUS = [
    # 递归删除根 / 家目录 / 通配一切
    (r"\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*\s+)?(-[a-zA-Z]*f[a-zA-Z]*\s+)?/(\s|$|\*)", "递归删除根目录"),
    (r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*f?[a-zA-Z]*\s+~(\s|/|$)", "递归删除家目录"),
    (r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*f?[a-zA-Z]*\s+\*(\s|$)", "通配删除当前目录全部"),
    # 磁盘 / 分区
    (r"\bmkfs(\.\w+)?\b", "格式化文件系统"),
    (r"\bdd\s+.*of=/dev/(sd|hd|nvme|disk)", "直接写裸设备"),
    (r"\bdiskpart\b", "磁盘分区工具"),
    (r"\bformat\s+[a-zA-Z]:", "格式化盘符"),
    # 权限/属主批量改写
    (r"\bchmod\s+(-R\s+)?777\s+/(\s|$)", "根目录改 777"),
    (r"\bchmod\s+-R\s+777\s+~", "家目录递归改 777"),
    (r"\btakeown\b.*\s/f\b", "夺取文件所有权"),
    # 远程代码直接执行
    (r"\b(curl|wget)\b[^|;&]*\|\s*(ba|z|k|da)?sh\b", "下载内容管道进 shell"),
    (r"\b(curl|wget)\b[^|;&]*\|\s*python", "下载内容管道进 python"),
    (r"\biex\s*\(|Invoke-Expression\b", "PowerShell 动态执行"),
    (r"\bInvoke-WebRequest\b[^|;&]*-OutFile\b.*\|\s*&", "下载即执行"),
    # Git 破坏性操作
    (r"\bgit\s+push\b.*\s(--force\b|--force-with-lease\b|-f\b)", "强推远端"),
    (r"\bgit\s+reset\s+--hard\b", "硬重置（丢弃未提交改动）"),
    (r"\bgit\s+clean\s+-[a-zA-Z]*[xfd]", "清理未跟踪文件"),
    # 注册表 / 服务 / 计划任务
    (r"\breg\s+delete\b", "删除注册表项"),
    (r"\bsc\s+delete\b", "删除服务"),
    (r"\bschtasks\s+/delete\b", "删除计划任务"),
    # fork bomb
    (r":\(\)\s*\{.*\|.*&.*\}\s*;?\s*:", "fork bomb"),
    # 关掉安全设施
    (r"\bsystemctl\s+(stop|disable)\s+(firewalld|ufw|fail2ban)", "关闭防火墙/防护"),
    (r"\bsetenforce\s+0\b", "关闭 SELinux"),
]

COMPILED = [(re.compile(p), why) for p, why in DANGEROUS]

# ---------------------------------------------------------------------------
# 敏感文件保护（补 Claude Code 权限规则的漏洞）
#
# 背景：settings.json 的 `Read(./.env)` 只挡得住"点名读"的命令（cat/head 被拦），
# 实测 `grep -r SECRET_KEY .` 会把 .env 内容原样打出来 —— 因为权限规则按命令名
# 匹配，换个命令名就绕过了。这里做路径级补漏。
#
# 策略：命令里同时出现「敏感文件名」+「读类命令」才拦。
# 这样 `cp .env.example .env`（写）、`echo X > .env`（写）不会被误杀。
# ---------------------------------------------------------------------------
SENSITIVE_FILES = re.compile(
    r"(\.env(\.[\w-]+)?|\.envrc|id_rsa|id_ed25519|id_ecdsa|"
    r"[\w.-]+\.pem|[\w.-]+\.p12|[\w.-]+\.pfx|"
    r"\.npmrc|\.netrc|credentials(\.json)?|service[-_]account[\w.-]*\.json|"
    r"\.git-credentials|\.aws/credentials|\.docker/config\.json)",
    re.IGNORECASE,
)

# 模板文件不是密钥；放在 secrets/.ssh/.aws 里的仍按密钥处理
TEMPLATE_FILES = re.compile(r"(?i)(\.env\.(?:example|sample|template|dist)|id_rsa\.pub)")


def sensitive_hit(text: str):
    cleaned = TEMPLATE_FILES.sub("", text or "")
    return SENSITIVE_FILES.search(cleaned)


# 能读出文件内容的命令
READ_COMMANDS = re.compile(
    r"(^|[|;&(\s])"
    r"(cat|head|tail|less|more|grep|egrep|rg|ag|awk|sed|xxd|od|strings|"
    r"type|sort|uniq|cut|nl|diff|fold|expand|base64|tar|zip|7z|"
    r"tac|jq|bat|hexdump|certutil|findstr|"
    r"cp|copy|mv|move|install|ln|"
    r"get-content|gc|select-string|sls|"
    r"python|python3|node|perl|ruby|php|"
    r"env|printenv|set|declare|export)\b",
    re.IGNORECASE,
)


def write_only(command: str) -> bool:
    """只写/只改名、不读内容的命令。复合命令一律不算。"""
    if re.search(r"[;&|\n]", command):
        return False
    parts = command.strip().split()
    if not parts:
        return False
    head = parts[0].lower()
    if head not in ("cp", "copy", "mv", "move", "touch", "mkdir", "ln", "install"):
        return False
    if head in ("cp", "copy", "mv", "move", "ln", "install"):
        args = [p for p in parts[1:] if not p.startswith("-")]
        if len(args) >= 2:
            return not any(sensitive_hit(p) for p in args[:-1])
    return True



def log(entry: dict) -> None:
    """追加一行 JSON 到审计日志。失败也不能影响主流程。"""
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def emit_deny(reason: str) -> None:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }, ensure_ascii=False))
    sys.exit(0)


def main() -> None:
    try:
        # 钩子模式下 stdout 是管道，按 UTF-8 输出 JSON；控制台运行时保留系统编码。
        if not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    raw = ""
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        # 解析不了就放行，绝不因为钩子自身出错而卡住工作流
        sys.exit(0)

    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    command = tool_input.get("command") or ""

    entry = {
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "session": (data.get("session_id") or "")[:8],
        "cwd": data.get("cwd", ""),
        "tool": tool,
        "command": command,
    }

    if tool != "Bash" or not command:
        log({**entry, "decision": "n/a"})
        sys.exit(0)

    for rx, why in COMPILED:
        if rx.search(command):
            log({**entry, "decision": "deny", "reason": why})
            emit_deny(f"已拦截：{why}。这条命令命中本地安全策略，未执行。如确需执行，请用户手动运行。")
            return

    # --- 敏感文件路径级拦截（补 Read 规则的盲区）---
    hit = sensitive_hit(command)
    if hit and not write_only(command) and READ_COMMANDS.search(command):
        log({**entry, "decision": "deny", "reason": f"读取敏感文件 {hit.group(0)}"})
        emit_deny(
            f"已拦截：这条命令会读取敏感文件（{hit.group(0)}）。"
            f"Claude Code 的文件级 deny 规则只挡得住点名读的命令，"
            f"换 cat/head/grep/python 等就绕过了，所以在这里按路径再拦一道。"
            f"如确实需要，请用户自己查看该文件。"
        )
        return

    # --- 只记录不拦截：递归搜索可能顺带扫到密钥，留痕备查 ---
    if re.search(r"\b(grep|rg|ag)\b[^|;&]*\s-[a-zA-Z]*[rR]", command) and \
       re.search(r"(?i)(secret|token|password|passwd|credential|private[_-]?key|api[_-]?key)", command):
        log({**entry, "decision": "suspect", "reason": "递归搜索密钥类关键词"})
    else:
        log({**entry, "decision": "pass"})
    # 不表态 → 落回 Claude Code 正常权限流程
    sys.exit(0)


if __name__ == "__main__":
    main()
