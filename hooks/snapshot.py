#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
影子快照：每次你按下回车之前，给当前项目拍一张 git 快照。

为什么这么做
------------
沙箱防的是"写到工作区外面"，防不住"在工作区里删错"。而误操作的解药不是禁止，
是**能撤回到事发之前**。所以这里用独立的裸仓库（bare repo）记录项目状态：

  - 不碰你自己的 .git，不产生额外的 commit，不改你的分支
  - 默认存在 ~/.claude/snapshots，可用环境变量指到另一个盘，盘坏了不会跟着一起没
  - 每轮一条，只存变化的文件，磁盘占用很小

环境变量：
  CLAUDE_HOOKS_DATA_DIR          日志与状态目录，默认 ~/.claude
  CLAUDE_SNAPSHOT_DIR            快照仓库根目录，默认 <数据目录>/snapshots
  CLAUDE_SNAPSHOT_EXPORT_DIR     导出目录，默认 <数据目录>/snapshot-exports

用法
----
  （钩子模式）由 Claude Code 的 UserPromptSubmit 自动调用，静默执行
  python snapshot.py now             立即拍一张
  python snapshot.py list            看最近 20 个快照
  python snapshot.py export <编号>   把某个快照导出成一份副本（不动原文件）
  python snapshot.py status          看当前项目快照状态

恢复为什么是"导出"而不是"回滚"
------------------------------
直接回滚会再次覆盖你的文件——那是第二次误操作的机会。导出一份副本给你比对，
确认无误再自己拷回去，多一步，但不会连错两次。
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime

HOME = os.path.expanduser("~")
DATA_DIR = os.environ.get("CLAUDE_HOOKS_DATA_DIR") or os.path.join(HOME, ".claude")
LOG_DIR = os.path.join(DATA_DIR, "ops-log")
STATE_FILE = os.path.join(LOG_DIR, "snapshot-state.json")

# 快照仓库与导出的位置：默认放在 Claude 配置目录下，可用环境变量改到别的盘
SNAPSHOT_DIR = (os.environ.get("CLAUDE_SNAPSHOT_DIR")
                or os.path.join(DATA_DIR, "snapshots"))
EXPORT_ROOT = (os.environ.get("CLAUDE_SNAPSHOT_EXPORT_DIR")
               or os.path.join(DATA_DIR, "snapshot-exports"))

# 不纳入快照的东西（依赖目录、构建产物、密钥、大文件）
EXCLUDES = """\
node_modules/
.git/
.svn/
.hg/
dist/
build/
out/
.next/
.nuxt/
target/
obj/
bin/
__pycache__/
*.pyc
.venv/
venv/
env/
vendor/
.cache/
.parcel-cache/
coverage/
*.log
*.tmp
*.temp
*.swp
.DS_Store
Thumbs.db
*.zip
*.7z
*.rar
*.iso
*.img
*.vmdk
*.mp4
*.mkv
*.mp3
*.dll
*.exe
*.pdb
*.node
*.whl

# 密钥类文件不进快照，避免快照目录变成第二份泄密源
.env
.env.*
!.env.example
*.pem
id_rsa
id_ed25519
id_ecdsa
id_dsa
.git-credentials
.aws/
.ssh/
"""

# 绝不快照的位置（太大或没意义）
BLOCK_EXACT = {
    os.path.normcase(os.path.abspath(os.sep)),
    os.path.normcase(os.path.abspath(HOME)),
}
if os.name == "nt":
    BLOCK_EXACT.update({
        "c:\\",
        "d:\\",
        "e:\\",
        "f:\\",
        "g:\\",
        "h:\\",
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
    })
BLOCK_PREFIX = [
    os.path.normcase(os.path.abspath(DATA_DIR)) + os.sep,
    os.path.normcase(os.path.abspath(SNAPSHOT_DIR)) + os.sep,
    os.path.normcase(os.path.abspath(EXPORT_ROOT)) + os.sep,
]
if os.name == "nt":
    BLOCK_PREFIX += [
        "c:\\windows\\",
        "c:\\program files\\",
        "c:\\program files (x86)\\",
        "c:\\programdata\\",
        os.path.normcase(HOME) + "\\appdata\\",
    ]

GIT = shutil.which("git")
if not GIT and os.name == "nt":
    for _candidate in (r"C:\Program Files\Git\cmd\git.exe",
                       r"C:\Program Files (x86)\Git\cmd\git.exe"):
        if os.path.exists(_candidate):
            GIT = _candidate
            break


def git(args, cwd=None, timeout=25, env_extra=None):
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(
            [GIT] + args, cwd=cwd, capture_output=True, timeout=timeout, env=env,
        )
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:
        return 1, "", str(e)


def contains(root, child):
    root = os.path.normcase(os.path.abspath(root)).rstrip("\\/")
    child = os.path.normcase(os.path.abspath(child)).rstrip("\\/")
    return child == root or child.startswith(root + os.sep)


def blocked(project):
    p = os.path.normcase(os.path.abspath(project)).rstrip("\\/")
    with_sep = p + os.sep if p else os.sep
    if p in BLOCK_EXACT or with_sep in BLOCK_EXACT:
        return True
    for pre in BLOCK_PREFIX:
        if with_sep.startswith(pre):
            return True
    # 数据目录/快照目录/导出目录在项目内部时也不拍，否则会递归收录自己
    for own in (DATA_DIR, SNAPSHOT_DIR, EXPORT_ROOT):
        if contains(project, own):
            return True
    return False


def slug(project):
    p = os.path.normcase(os.path.abspath(project))
    h = hashlib.sha1(p.encode("utf-8")).hexdigest()[:10]
    name = os.path.basename(p) or "root"
    name = "".join(ch for ch in name if ch.isalnum() or ch in "-_")[:24]
    return f"{name}-{h}"


def snap_root():
    return SNAPSHOT_DIR


def repo_of(project):
    return os.path.join(snap_root(), slug(project), "repo.git")


def ensure_repo(project):
    repo = repo_of(project)
    if os.path.exists(os.path.join(repo, "HEAD")):
        return repo
    os.makedirs(repo, exist_ok=True)
    rc, out, err = git(["init", "--bare", "-q", repo], timeout=20)
    if rc != 0:
        raise RuntimeError(f"git init 失败: {err}")
    info = os.path.join(repo, "info")
    os.makedirs(info, exist_ok=True)
    with open(os.path.join(info, "exclude"), "w", encoding="utf-8") as f:
        f.write(EXCLUDES)
    return repo


def take_snapshot(project, session="", label="before"):
    """拍一张。返回 (ok, 说明, commit)。"""
    if not GIT or not os.path.exists(GIT):
        return False, "找不到 git", None
    if blocked(project):
        return False, "该目录不纳入快照（太大或属于系统目录）", None

    t0 = time.time()
    repo = ensure_repo(project)
    g = ["--git-dir", repo, "--work-tree", project,
         "-c", "user.name=CC-Snapshot", "-c", "user.email=snapshot@local",
         "-c", "core.autocrlf=false", "-c", "gc.auto=0"]

    rc, out, err = git(g + ["add", "-A", "--ignore-errors"], timeout=25)
    if rc == 124:
        return False, "项目太大，快照超时（已跳过）", None
    if rc != 0:
        return False, f"git add 失败: {err.strip()[:120]}", None

    rc, out, _ = git(g + ["diff", "--cached", "--quiet"], timeout=15)
    if rc == 0:
        # 没有变化：不产生空 commit，但仍刷新状态时间戳
        rc2, head, _ = git(g + ["rev-parse", "--short", "HEAD"], timeout=10)
        commit = head.strip() if rc2 == 0 else None
        if commit:
            write_state(project, commit, os.path.basename(repo), kept=True)
        return True, "无变化（沿用上一个快照）", commit

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    msg = f"snap {ts} | {label} | {session[:8]}"
    rc, out, err = git(g + ["commit", "-q", "-m", msg, "--no-verify"], timeout=25)
    if rc != 0:
        return False, f"git commit 失败: {err.strip()[:120]}", None

    rc, head, _ = git(g + ["rev-parse", "--short", "HEAD"], timeout=10)
    commit = head.strip() if rc == 0 else None
    write_state(project, commit, os.path.basename(repo), kept=False)

    rc, stat, _ = git(g + ["show", "--stat", "--oneline", "--format=", "HEAD"], timeout=15)
    changed = len([l for l in stat.splitlines() if l.strip()])
    return True, f"已记录 {changed} 处变化（{time.time()-t0:.1f}s）", commit


def write_state(project, commit, repo_name, kept):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "project": os.path.abspath(project),
                "time": datetime.now().strftime("%H:%M"),
                "commit": commit,
                "repo": repo_name,
                "kept": kept,
                "updated": datetime.now().isoformat(timespec="seconds"),
            }, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def list_snaps(project, n=20):
    repo = repo_of(project)
    if not os.path.exists(os.path.join(repo, "HEAD")):
        return []
    rc, out, _ = git(["--git-dir", repo, "log", f"-{n}",
                      "--pretty=%h|%ad|%s", "--date=format:%Y-%m-%d %H:%M:%S"], timeout=20)
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        if "|" in line:
            rows.append(line.split("|", 2))
    return rows


def export_snap(project, ref):
    repo = repo_of(project)
    if not os.path.exists(os.path.join(repo, "HEAD")):
        print("这个项目还没有任何快照。")
        return 1
    rc, full, _ = git(["--git-dir", repo, "rev-parse", ref], timeout=10)
    if rc != 0:
        print(f"找不到快照：{ref}（先用 list 看编号）")
        return 1
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(EXPORT_ROOT, f"{slug(project)}-{stamp}")
    os.makedirs(dest, exist_ok=True)
    rc, _, err = git(["--git-dir", repo, f"--work-tree={dest}",
                      "-c", "core.autocrlf=false",
                      "checkout", full.strip(), "--", "."], timeout=120)
    if rc != 0:
        print(f"导出失败：{err.strip()[:200]}")
        return 1
    print(f"已导出到：{dest}")
    print("原文件没有被改动。确认无误后，自己把需要的文件拷回项目目录。")
    return 0


# ---------------------------------------------------------------- 入口

def hook_mode():
    try:
        payload = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace") or "{}")
    except Exception:
        return 0
    project = payload.get("cwd") or os.getcwd()
    session = payload.get("session_id", "")
    try:
        take_snapshot(project, session, "before-prompt")
    except Exception:
        pass
    # UserPromptSubmit 的 stdout 会被注入到提示里，所以必须保持沉默
    return 0


def main():
    try:
        # 输出被管道捕获时按 UTF-8 写，便于 Claude Code 和现代终端解析；
        # 真正的交互式控制台由 Python 自己处理编码。
        if not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    argv = sys.argv[1:]
    if not argv:
        return hook_mode()

    cmd = argv[0].lower()
    project = os.getcwd()
    if len(argv) >= 2 and cmd in ("now", "list", "status", "export"):
        maybe = argv[1]
        if os.path.isdir(maybe):
            project = os.path.abspath(maybe)
            argv = [argv[0]] + argv[2:]

    if cmd == "now":
        ok, msg, commit = take_snapshot(project, "-", "manual")
        print(("[OK] " if ok else "[跳过] ") + msg + (f"  commit={commit}" if commit else ""))
        return 0 if ok else 1

    if cmd == "status":
        print(f"项目   : {project}")
        print(f"仓库   : {repo_of(project)}")
        rows = list_snaps(project, 1)
        if rows:
            print(f"最近快照: {rows[0][1]}  {rows[0][0]}")
        else:
            print("最近快照: 无")
        return 0

    if cmd == "list":
        rows = list_snaps(project, 20)
        if not rows:
            print("还没有快照。")
            return 0
        print(f"{'编号':<10} {'时间':<20} 说明")
        for h, t, s in rows:
            print(f"{h:<10} {t:<20} {s}")
        return 0

    if cmd == "export":
        if len(argv) < 2:
            print("用法：python snapshot.py export <编号>")
            return 2
        n = argv[1]
        rows = list_snaps(project, 50)
        if n.isdigit() and 1 <= int(n) <= len(rows):
            n = rows[int(n) - 1][0]
        return export_snap(project, n)

    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
