#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude Code 自动审批路由器（同时支持 PermissionRequest 与 PreToolUse 两个事件）

策略（自审批自己，但边界不变）：
  1. 读类工具（Read/Glob/Grep/LS…）           -> allow
  2. Bash：整条命令链每一段都是只读           -> allow
     能解析：cd / pushd / popd、for·while·if·do·done·then 等 shell 关键字、
             变量赋值 VAR=xx、$(...) 与 `...` 命令替换、2>&1 与 2>/dev/null 这类重定向
     不解析：case 结构、进程替换 >( ) <( )、写重定向、非只读程序 -> 一律不表态
  3. Write/Edit：路径在会话工作目录内          -> allow；工作目录外 -> 不表态（落回 Claude Code 权限框）
  4. 命中密钥名单（.env / id_rsa / *.pem / secrets/） -> deny（比 settings.deny 更早拦下）
  5. 其余工具（npm install、git push…）        -> 不表态，交给 Claude Code 审批框

失败方向永远是"更严格"：解析异常、超时、未知结构一律不表态，绝不因为脚本出错就放行。
每条决定写入 $CLAUDE_HOOKS_DATA_DIR/permission-router.log
（默认 ~/.claude/permission-router.log），不静默。
"""

import json
import os
import re
import sys
from datetime import datetime

HOME = os.path.expanduser("~")
DATA_DIR = os.environ.get("CLAUDE_HOOKS_DATA_DIR") or os.path.join(HOME, ".claude")
LOG_PATH = os.path.join(DATA_DIR, "permission-router.log")

# ---------- 只读程序 ----------
READ_ONLY_PROGRAMS = {
    "ls", "dir", "cat", "head", "tail", "grep", "egrep", "fgrep", "rg", "wc",
    "stat", "file", "du", "df", "pwd", "echo", "printf", "sort", "uniq",
    "cut", "tr", "which", "whereis", "tree", "realpath", "readlink",
    "basename", "dirname", "md5sum", "sha1sum", "sha256sum", "cmp", "diff",
    "date", "whoami", "hostname", "printenv", "true", "false",
    "jq", "column", "nl", "tac", "rev", "comm", "join", "paste",
    "test", "[", "[[", "]", "]]", "type", "uname", "id", "groups", "seq", "cal",
}

# 只改变当前目录，不改磁盘：作为"中性段"处理，不下判断
NEUTRAL_PROGRAMS = {"cd", "pushd", "popd", ":"}

# shell 关键字：本身不是命令
SHELL_KEYWORDS = {
    "for", "while", "until", "if", "then", "else", "elif", "fi",
    "do", "done", "in", "select", "function", "time", "!",
}

FIND_FORBIDDEN = ("-delete", "-exec", "-execdir", "-ok", "-okdir",
                  "-fprint", "-fprint0", "-fprintf", "-fls")

GIT_READONLY = {"status", "log", "diff", "show", "branch", "remote",
                "rev-parse", "ls-files", "describe", "blame", "shortlog"}

# 这些程序带输出参数时会写文件
OUTPUT_ARG_FLAGS = {
    "sort": ("-o", "--output"),
    "tree": ("-o",),
    "uniq": (),
}

SAFE_REDIRECT_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr", "nul", "/dev/tty"}

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
READ_TOOLS = {"Read", "Glob", "Grep", "LS", "NotebookRead", "WebFetch", "WebSearch"}

SECRET_PATTERNS = [
    re.compile(r"(^|[/\\])\.env(\.[\w.-]+)?$"),
    re.compile(r"(^|[/\\])id_(rsa|ed25519|ecdsa|dsa)$"),
    re.compile(r"\.pem$"),
    re.compile(r"(^|[/\\])secrets([/\\]|$)"),
    re.compile(r"\.credentials(\.[\w-]+)?$"),
    re.compile(r"(^|[/\\])\.ssh([/\\]|$)"),
    re.compile(r"\.git-credentials$"),
    re.compile(r"(^|[/\\])\.aws([/\\]|$)"),
]

# 这些是模板文件，不是密钥本体
TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
SENSITIVE_DIRS = re.compile(r"(^|[/\\])(secrets|\.ssh|\.aws)([/\\]|$)", re.IGNORECASE)


def is_template(candidate):
    """模板文件不算密钥；但放在 secrets/.ssh/.aws 里的仍按密钥处理。"""
    if not candidate.lower().endswith(TEMPLATE_SUFFIXES):
        return False
    return not SENSITIVE_DIRS.search(candidate.replace("\\", "/"))


def log(line):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"{stamp}\t{line}\n")
    except Exception:
        pass


def emit(event, decision, reason=""):
    """decision: allow / deny / None"""
    if decision is None:
        return
    if event == "PreToolUse":
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
            }
        }
        if reason:
            out["hookSpecificOutput"]["permissionDecisionReason"] = reason
    else:
        inner = {"behavior": decision}
        if reason:
            inner["message"] = reason
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": inner,
            }
        }
    print(json.dumps(out, ensure_ascii=False))


# ---------- 命令解析 ----------
def read_paren(s, start):
    """s[start] == '(' ，返回 (内部文本, 右括号之后的下标)；失败返回 (None, -1)"""
    depth = 0
    i = start
    n = len(s)
    q = None
    while i < n:
        c = s[i]
        if q:
            if c == q:
                q = None
            elif c == "\\" and q == '"' and i + 1 < n:
                i += 2
                continue
            i += 1
            continue
        if c in "'\"":
            q = c
            i += 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return s[start + 1:i], i + 1
        i += 1
    return None, -1


def find_substitutions(s):
    """返回 (子命令列表, 错误原因)。双引号内的 $(...) 与 `...` 同样会执行，一并抽取。"""
    subs = []
    i = 0
    n = len(s)
    q = None
    in_single = False
    while i < n:
        c = s[i]
        if in_single:
            if c == "'":
                in_single = False
            i += 1
            continue
        if q:  # 双引号内
            if c == q:
                q = None
                i += 1
                continue
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == "`":
                j = s.find("`", i + 1)
                if j < 0:
                    return None, "反引号未闭合"
                subs.append(s[i + 1:j])
                i = j + 1
                continue
            if s[i:i + 2] == "$(":
                inner, end = read_paren(s, i + 1)
                if end < 0:
                    return None, "$() 未闭合"
                subs.append(inner)
                i = end
                continue
            i += 1
            continue
        if c == "'":
            in_single = True
            i += 1
            continue
        if c == '"':
            q = c
            i += 1
            continue
        if c == "`":
            j = s.find("`", i + 1)
            if j < 0:
                return None, "反引号未闭合"
            subs.append(s[i + 1:j])
            i = j + 1
            continue
        if s[i:i + 2] in (">(", "<("):
            return None, "进程替换"
        if s[i:i + 2] == "$(":
            inner, end = read_paren(s, i + 1)
            if end < 0:
                return None, "$() 未闭合"
            subs.append(inner)
            i = end
            continue
        i += 1
    return subs, ""


def split_segments(cmd):
    """按 ; | || |& && & 换行切分，引号内与 >& 不切"""
    segs, buf = [], []
    i, n = 0, len(cmd)
    q = None
    while i < n:
        c = cmd[i]
        if q:
            buf.append(c)
            if c == q:
                q = None
            elif c == "\\" and q == '"' and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            i += 1
            continue
        if c in "'\"":
            q = c
            buf.append(c)
            i += 1
            continue
        if c in ";|\n":
            segs.append("".join(buf))
            buf = []
            i += 2 if cmd[i:i + 2] in ("||", "|&") else 1
            continue
        if c == "&":
            if i > 0 and cmd[i - 1] == ">":  # >&1 / 2>&1 的重定向
                buf.append(c)
                i += 1
                continue
            segs.append("".join(buf))
            buf = []
            i += 2 if cmd[i:i + 2] == "&&" else 1
            continue
        buf.append(c)
        i += 1
    segs.append("".join(buf))
    return [x.strip() for x in segs if x.strip()]


def write_redirect(seg):
    """返回 (是否写文件, 目标)。只认引号外的 > >>"""
    i, n, q = 0, len(seg), None
    while i < n:
        c = seg[i]
        if q:
            if c == q:
                q = None
            elif c == "\\" and q == '"' and i + 1 < n:
                i += 2
                continue
            i += 1
            continue
        if c in "'\"":
            q = c
            i += 1
            continue
        if c == ">":
            j = i + 1
            if j < n and seg[j] == ">":
                j += 1
            k = j
            while k < n and seg[k] == " ":
                k += 1
            if k < n and seg[k] == "&":  # >&1 复制描述符
                m = k + 1
                if m < n and seg[m].isdigit():
                    i = m + 1
                    continue
            if k < n and seg[k] in "'\"":
                qq = seg[k]
                e = k + 1
                while e < n and seg[e] != qq:
                    e += 1
                target = seg[k + 1:e]
                i = e + 1
            else:
                e = k
                while e < n and seg[e] not in " \t":
                    e += 1
                target = seg[k:e]
                i = e
            tn = target.lower().replace("\\", "/")
            if tn in SAFE_REDIRECT_TARGETS:
                continue
            return True, target
        i += 1
    return False, ""


def tokenize(seg):
    toks, buf = [], []
    i, n, q = 0, len(seg), None
    while i < n:
        c = seg[i]
        if q:
            if c == q:
                q = None
            elif c == "\\" and q == '"' and i + 1 < n:
                buf.append(seg[i + 1])
                i += 2
                continue
            else:
                buf.append(c)
            i += 1
            continue
        if c in "'\"":
            q = c
            i += 1
            continue
        if c in " \t":
            if buf:
                toks.append("".join(buf))
                buf = []
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            buf.append(seg[i + 1])
            i += 2
            continue
        buf.append(c)
        i += 1
    if buf:
        toks.append("".join(buf))
    return toks


def prog_name(tok):
    p = os.path.basename(tok.replace("\\", "/")).lower()
    if p.endswith(".exe"):
        p = p[:-4]
    return p


def check_program(prog, toks):
    if prog == "git":
        raw = toks[1:]
        # -c/--config 可以注入 core.pager、diff.external 等，等于执行任意命令
        if any(t in ("-c", "--config") or t.startswith("--config=") for t in raw):
            return False, "git -c/--config 可注入配置"
        if "--ext-diff" in raw:
            return False, "git --ext-diff 会执行外部程序"
        args = [t for t in raw if not t.startswith("-")]
        # git -C path status 这类要跳过 -C 的值
        if toks[1:2] and toks[1] == "-C" and len(toks) >= 3:
            args = [t for t in toks[3:] if not t.startswith("-")]
        sub = args[0].lower() if args else ""
        if sub == "branch":
            mutating = {
                "-d", "-D", "--delete", "-m", "-M", "--move", "-c", "-C",
                "--copy", "-f", "--force", "-u", "--set-upstream-to",
                "--unset-upstream", "--edit-description", "--track", "--no-track",
            }
            if any(t in mutating or t.startswith(("--set-upstream-to=", "--delete=")) for t in raw):
                return False, "git branch 带写参数"

            # 除了 --list/-l，位置参数通常是新建分支（git branch foo）。
            # 只读选项的取值（--contains HEAD 等）不算位置参数。
            value_flags = {"--contains", "--no-contains", "--merged", "--no-merged",
                           "--points-at", "--format", "--sort"}
            positional = []
            skip_next = False
            for token in raw[1:]:
                if skip_next:
                    skip_next = False
                    continue
                if token in value_flags:
                    skip_next = True
                    continue
                if any(token.startswith(flag + "=") for flag in value_flags):
                    continue
                if not token.startswith("-"):
                    positional.append(token)
            if positional and "--list" not in raw and "-l" not in raw:
                return False, "git branch 带位置参数（创建分支）"
            return True, "git branch 只读"
        if sub == "remote":
            action = args[1].lower() if len(args) > 1 else ""
            if action and action not in ("show", "get-url"):
                return False, "git remote 非只读动作 " + action
            return True, "git remote 只读"
        if sub in GIT_READONLY:
            return True, "git 只读子命令"
        return False, "git 非只读子命令 " + (sub or "(空)")
    if prog == "env":
        # env 是包装器：env VAR=x cmd 要按 cmd 判断，不能整条当只读
        i = 1
        while i < len(toks):
            t = toks[i]
            if t in ("-u", "--unset") and i + 1 < len(toks):
                i += 2
                continue
            if t.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
                i += 1
                continue
            break
        if i >= len(toks):
            return True, "env 只列环境变量"
        ok, why = check_program(prog_name(toks[i]), toks[i:])
        return ok, "env 包装: " + why
    if prog == "find":
        for t in toks[1:]:
            if t in FIND_FORBIDDEN:
                return False, "find 带写/执行参数 " + t
        return True, "find 只读"
    if prog == "sed":
        return False, "sed 不做判定"
    if prog in ("awk", "gawk", "perl", "python", "python3", "node", "powershell"):
        return False, "解释器不做判定 " + prog
    if prog in OUTPUT_ARG_FLAGS:
        flags = OUTPUT_ARG_FLAGS[prog]
        for t in toks[1:]:
            if t in flags or any(t.startswith(f + "=") for f in flags if f.startswith("--")):
                return False, f"{prog} 带输出参数 {t}"
        if prog == "uniq" and len([t for t in toks[1:] if not t.startswith("-")]) >= 2:
            return False, "uniq 带输出文件名"
        return True, "只读程序"
    if prog == "date":
        for t in toks[1:]:
            if t in ("-s", "--set"):
                return False, "date 会改系统时间"
        return True, "只读程序"
    if prog == "hostname":
        if len([t for t in toks[1:] if not t.startswith("-")]) > 0:
            return False, "hostname 带参数会改名"
        return True, "只读程序"
    if prog in READ_ONLY_PROGRAMS:
        return True, "只读程序"
    return False, "非只读程序 " + prog


def segment_ok(seg):
    toks = tokenize(seg)
    if not toks:
        return True, "空段"
    i = 0
    while i < len(toks):
        t = toks[i]
        low = t.lower()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):  # 变量赋值
            i += 1
            continue
        if re.match(r"^\d*$", t) or t.startswith("#"):
            i += 1
            continue
        if low in SHELL_KEYWORDS:
            if low == "for":
                j = i + 1
                while j < len(toks) and toks[j].lower() != "do":
                    j += 1
                i = j + 1 if j < len(toks) else len(toks)
                continue
            i += 1
            continue
        if low in NEUTRAL_PROGRAMS:
            i += 2 if i + 1 < len(toks) else 1  # 跳过命令本身与其唯一的参数
            continue
        ok, reason = check_program(prog_name(t), toks[i:])
        if not ok:
            return False, reason
        return True, reason
    return True, "只有关键字/赋值"


def analyze(cmd, depth=0):
    if depth > 3:
        return False, "命令替换嵌套过深"
    subs, err = find_substitutions(cmd)
    if err:
        return False, err
    for sub in subs:
        ok, r = analyze(sub, depth + 1)
        if not ok:
            return False, "命令替换内不可读: " + r
    for seg in split_segments(cmd):
        bad, target = write_redirect(seg)
        if bad:
            return False, "写重定向 -> " + target
        ok, r = segment_ok(seg)
        if not ok:
            return False, f"{r}: {seg[:70]}"
    return True, "整条命令链只读"


# ---------- 路径与密钥 ----------
def inside(path, roots):
    try:
        target = os.path.normcase(os.path.realpath(path))
    except Exception:
        return False
    for root in roots:
        if not root:
            continue
        try:
            base = os.path.normcase(os.path.realpath(root))
        except Exception:
            continue
        if target == base or target.startswith(base + os.sep):
            return True
    return False


def secret_hit(text):
    s = (text or "").strip().strip("'\"")
    norm = s.replace("\\", "/")
    candidates = [norm, os.path.basename(norm)]
    # 命令里的路径通常不是独立字符串（如 "cat .env"），按分隔符拆开再匹配，
    # 否则 (^|[/\\]) 只能命中 "./.env" 这类写法，会漏掉最常见的 "cat .env"。
    candidates += [t for t in re.split(r"[\s'\"`;|&<>()=,]+", norm) if t]
    for pat in SECRET_PATTERNS:
        for candidate in candidates:
            if is_template(candidate):
                continue
            if pat.search(candidate):
                return True
    return False


WRITE_ONLY_COMMANDS = {"cp", "copy", "mv", "move", "install", "ln", "touch", "mkdir"}


def only_writes_secret(command):
    """cp .env.example .env、touch .env 这类只写密钥路径的命令不算读取。

    复制/移动时只要源也是密钥，仍按读取处理；模板文件不算密钥。
    复合命令一律不算，避免 touch x && cat .env 混过去。
    """
    if re.search(r"[;&|\n]", command):
        return False
    toks = tokenize(command)
    if not toks:
        return False
    head = prog_name(toks[0])
    if head not in WRITE_ONLY_COMMANDS:
        return False
    args = [t for t in toks[1:] if not t.startswith("-")]
    if not args:
        return False
    if head in ("cp", "copy", "mv", "move", "install", "ln") and len(args) >= 2:
        sources, dest = args[:-1], args[-1]
    else:
        sources, dest = [], args[-1]
    return secret_hit(dest) and not any(secret_hit(src) for src in sources)


def decide_write(tool_input, cwd):
    path = (tool_input.get("file_path") or tool_input.get("notebook_path")
            or tool_input.get("path") or "")
    if not path:
        return None, "无路径字段"
    if secret_hit(path):
        return "deny", "命中密钥名单"
    return ("allow", "工作区内写入") if inside(path, [cwd] if cwd else []) else (None, "工作区外写入")


def main():
    try:
        # 钩子模式下 stdout 是管道，Claude Code 按 UTF-8 解析 JSON；
        # 直接在控制台运行时保留系统编码，避免中文帮助信息变乱码。
        if not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    except Exception:
        try:
            raw = sys.stdin.read()
        except Exception:
            raw = ""
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        log("PARSE_FAIL\t不表态")
        return

    event = payload.get("hook_event_name") or "PermissionRequest"
    if event not in ("PermissionRequest", "PreToolUse"):
        event = "PermissionRequest"
    tool = payload.get("tool_name") or ""
    tool_input = payload.get("tool_input") or {}
    cwd = payload.get("cwd") or os.getcwd()

    try:
        if tool == "Bash":
            command = tool_input.get("command") or ""
            detail = command[:200]
            if secret_hit(command) and not only_writes_secret(command):
                decision, reason = "deny", "命令中含密钥路径"
            else:
                ok, why = analyze(command)
                decision, reason = ("allow", why) if ok else (None, why)
        elif tool in WRITE_TOOLS:
            detail = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
            decision, reason = decide_write(tool_input, cwd)
        elif tool in READ_TOOLS:
            detail = str(tool_input.get("file_path") or tool_input.get("path")
                         or tool_input.get("pattern") or "")
            if secret_hit(detail):
                decision, reason = "deny", "命中密钥名单"
            else:
                decision, reason = "allow", "读类工具"
        else:
            decision, reason = None, f"未纳入规则的工具 {tool}"
            detail = ""
    except Exception as exc:
        log(f"ERROR\t{event}\t{tool}\t{type(exc).__name__}\t不表态")
        return

    tag = {"allow": "ALLOW", "deny": "DENY", None: "PASS"}[decision]
    log(f"{tag}\t{event}\t{tool}\t{reason}\t{detail}")
    emit(event, decision, reason)


if __name__ == "__main__":
    main()
