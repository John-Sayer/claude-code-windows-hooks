# Claude Code Windows Hooks

A set of local hooks for [Claude Code](https://claude.com/claude-code) on Windows: fewer repetitive permission prompts, a guard against obviously destructive commands, human-readable operation logs, shadow snapshots before changes, and automatic session titles.

This is not an Anthropic project and not a security product.

## What is included

| File | Hook event | Purpose |
| --- | --- | --- |
| `hooks/permission_router.py` | `PreToolUse`, `PermissionRequest` | Auto-approves read-only command chains and in-workspace writes; denies secret paths |
| `hooks/bash_audit.py` | `PreToolUse` (Bash) | Audits every Bash command; blocks patterns that are almost never benign; closes a path-level gap for sensitive files |
| `hooks/ops_log.py` | `PreToolUse` (Bash/Write/Edit, etc.) | Turns mutating operations into plain-language messages and JSONL records, including whether they can be undone |
| `hooks/snapshot.py` | `UserPromptSubmit` | Takes a Git shadow snapshot of the project before each prompt |
| `hooks/auto_title.py` | `UserPromptSubmit` | Generates a short title from the first user message when a session has none |
| `settings.example.json` | — | Registration example to merge into your own `settings.json` |
| `tools/check_repo.py` | — | Pre-publish scan for secrets, local paths and optional private terms |

## Design principles

- **Fail stricter, not looser**: on parse errors, timeouts or unknown structures the hooks emit no decision. Claude Code then falls back to its normal permission flow; a broken hook never turns into an automatic allow.
- **Reduce prompts, do not pretend to be a sandbox**: `permission_router.py` saves clicks. Real boundaries still belong in `permissions.deny` and OS-level access control.
- **Never silent**: permission decisions, Bash commands and operations are written to disk. Logging failures do not block the workflow.
- **Never rewrite commands**: blocked commands are denied with a reason. They are not silently rewritten and executed.
- **Prefer misses over false positives**: `bash_audit.py` only blocks patterns that are almost never benign; everything else goes back to the normal permission flow.

## Installation

### Requirements

- Windows 10 or Windows 11.
- Python 3.8 or newer. The hooks use only the standard library; no `pip install` is needed.
- Claude Code.
- Git. Only `snapshot.py` needs it; without Git, snapshots are skipped and the other hooks keep working.

### Copy the files

Copy the `hooks` directory into your Claude Code configuration directory, for example:

```text
C:/Users/YOUR_NAME/.claude/hooks/
    permission_router.py
    bash_audit.py
    ops_log.py
    snapshot.py
    auto_title.py
```

### Register the hooks

Open your own `C:/Users/YOUR_NAME/.claude/settings.json` and merge the `hooks` object from `settings.example.json`. Do not overwrite the rest of your settings.

The example matches the actual script behavior:

- `PreToolUse` matcher `Bash` runs `bash_audit.py`.
- `PreToolUse` matcher `Bash|Write|Edit|MultiEdit|NotebookEdit` runs `ops_log.py` and `permission_router.py`.
- `PermissionRequest` with the same matcher runs `permission_router.py` again.
- `UserPromptSubmit` runs `snapshot.py` and `auto_title.py`.

When several hooks are registered for one event, Claude Code combines their decisions. Do not rely on execution order; each script is responsible for its own allow/deny decision.

Windows path notes:

- Use **absolute paths** and forward slashes in hook commands, e.g. `C:/Users/YOUR_NAME/.claude/hooks/bash_audit.py`. This avoids double-escaping backslashes in JSON and works in Claude Code on Windows.
- Replace `YOUR_NAME` with your own user name; it is not an environment variable.
- If `python` is not on PATH, or resolves to the Microsoft Store alias, use `py -3 ".../xxx.py"` or the full path to Python.
- Each hook has a `timeout`. Raise it on slow machines or large projects, but do not remove it.

### Optional environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `CLAUDE_HOOKS_DATA_DIR` | `%USERPROFILE%/.claude` | Root for logs, state and the default snapshot directory |
| `CLAUDE_SNAPSHOT_DIR` | `<data dir>/snapshots` | Root for shadow-snapshot bare repositories |
| `CLAUDE_SNAPSHOT_EXPORT_DIR` | `<data dir>/snapshot-exports` | Destination for `snapshot.py export` |
| `CLAUDE_TITLE_MODEL` | empty | Model name for automatic titles |
| `CLAUDE_TITLE_API` | empty | Path to a Python API file for automatic titles |
| `CLAUDE_TITLE_BASE_URL` | empty | Base URL of an OpenAI-compatible endpoint, e.g. `https://host/v1` |
| `CLAUDE_TITLE_API_KEY` | empty | Bearer token for the HTTP endpoint |
| `CLAUDE_TITLE_TIMEOUT` | `8` | Maximum seconds to wait for a title, capped at 25 |

Set them in the OS environment or in the `env` object of `settings.json`. Note that `settings.json` is plain text; prefer user environment variables for API keys and never commit them.

### Verify

Feed an empty JSON object to each hook to confirm that it starts without errors:

```powershell
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/permission_router.py
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/bash_audit.py
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/ops_log.py
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/auto_title.py
python C:/Users/YOUR_NAME/.claude/hooks/snapshot.py status
```

The first four producing no output and exit code 0 is normal. Then start Claude Code, check `/hooks`, and try one read-only command and one file write.

## Hook details

### permission_router.py

An auto-approval router that supports both `PreToolUse` and `PermissionRequest` output formats.

It allows:

- Read tools: `Read`, `Glob`, `Grep`, `LS`, `NotebookRead`, `WebFetch`, `WebSearch` — only if your matcher includes them.
- Bash: every segment of the command chain is a read-only program. The parser understands `cd`/`pushd`/`popd`, `for`/`while`/`if`/`then`/`do`/`done`, variable assignments, `$(...)` and backtick substitutions, and redirections such as `2>&1` and `2>/dev/null`.
- Write tools: `Write`, `Edit`, `MultiEdit`, `NotebookEdit` when the target is inside the session working directory.

It denies:

- Paths matching the secret list: `.env`, `id_rsa`, `id_ed25519`, `*.pem`, `secrets/`, `.ssh/`, `.aws/`, `.git-credentials`, `.credentials*`.
- Bash commands that mention a secret path together with `cat`, `cp`, `grep` and similar. Initializing `cp .env.example .env` is exempt because it only writes the secret path.

It emits no decision (normal permission flow) for:

- Write redirections, process substitution, `case` blocks, `sed`, and interpreters such as `awk`/`python`/`node`/`powershell`.
- Non-read-only `git` subcommands, `npm install`, `git push`, and so on.
- Writes outside the working directory.

Anything it cannot parse is passed back to Claude Code, so the worst case is one extra prompt, not one extra allow. Every decision is appended to `permission-router.log`.

### bash_audit.py

A Bash command auditor with two jobs:

1. Deny dangerous patterns such as recursive deletion of the root/home/entire current directory, formatting disks, writing raw devices, piping downloads into a shell, `git reset --hard`, `git clean -xfd`, deleting registry keys/services/scheduled tasks, disabling firewalls, and fork bombs.
2. Catch path-level sensitive-file reads that file-level permission rules miss. For example, `grep -r SECRET_KEY .` can print `.env` even when `Read(./.env)` is denied. The hook denies when a sensitive file name and a reading command appear together. Write-only operations such as `cp .env.example .env` are not blocked.

Every Bash command is appended to `bash-audit.log`, including those that pass. The log is the audit baseline.

This is a blacklist, not a security boundary. Obfuscation, encoded commands or a custom script can bypass it. Do not treat it as proof that a command is safe.

### ops_log.py

Turns operations into plain language and prints a `systemMessage` only when something changes, for example:

```text
CC ▸ [改] src/app.py（3 处替换）
     撤销：可从快照恢复（14:32 那张）
```

- Read-only operations are logged but not shown.
- Writes, edits, deletions, network access and system changes get different risk levels.
- The "can it be undone" line reads the latest snapshot for the current project from `snapshot-state.json`.
- Everything is recorded in `ops-log/YYYY-MM-DD.jsonl`, including raw Bash commands.
- It never returns a `permissionDecision` and never exits non-zero, so it cannot fight with `bash_audit.py`.

### snapshot.py

Shadow snapshots. Before each prompt it records the current project state in a separate bare Git repository:

- It does not touch the project's own `.git`, create extra commits or change branches.
- By default snapshots live under `%USERPROFILE%/.claude/snapshots`; set `CLAUDE_SNAPSHOT_DIR` to put them on another drive.
- One bare repository per project, storing only changed files.
- Dependency directories, build output, large files, logs and common secret files (`.env`, `*.pem`, private keys, `.ssh/`, `.aws/`) are excluded.
- It refuses to snapshot the home directory, drive roots, Windows system directories, `AppData`, the data directory itself, the snapshot directory itself, or any project that contains those directories.

Command-line usage:

```powershell
python snapshot.py now              # take a snapshot now
python snapshot.py list             # show the latest 20 snapshots
python snapshot.py status           # show snapshot status for this project
python snapshot.py export 3         # export snapshot 3 to the export directory
```

Recovery is **export**, not rollback. Rolling back would overwrite files again and create a second chance for mistakes; export a copy, compare, then copy back what you need.

Snapshots are unencrypted Git repositories. Secret files are excluded by name, but renamed keys or inline secrets can still be captured. Keep the snapshot directory private.

### auto_title.py

When a session has no title, it generates a 6–14 character title from the first user message and appends it to the session JSONL as `custom-title`.

Title providers, tried in order:

1. A Python file pointed to by `CLAUDE_TITLE_API`. It must provide:

   ```python
   def chat(model, messages, max_tokens=40, think=False):
       return "title text", None
   ```

2. An OpenAI-compatible `POST {base}/chat/completions` endpoint configured with `CLAUDE_TITLE_BASE_URL` and `CLAUDE_TITLE_MODEL`. An optional `CLAUDE_TITLE_API_KEY` is sent as a Bearer token.
3. If neither works, a rule-based fallback takes the first sentence and strips openings such as "please".

It triggers once per session, and only while no title exists. On failure it removes its marker so the next message can retry. The first message may wait up to `CLAUDE_TITLE_TIMEOUT` seconds.

Two caveats:

- With an HTTP endpoint configured, the first user message is sent to that service. Do not enable it for sensitive content; prefer a local endpoint.
- It writes Claude Code's session JSONL format directly. If that format changes, the hook may stop working; remove its registration if so. The other hooks are unaffected.

## Windows specifics and limitations

- **Encoding**: the hooks decode stdin as UTF-8 and reconfigure stdout to UTF-8, so Chinese text does not turn into mojibake in pipes. The Claude Code hook protocol is UTF-8 JSON.
- **Paths**: use forward-slash absolute paths in `settings.json`. Internally the scripts use `os.path` and handle drive letters and backslashes.
- **Shell**: command parsing is done in Python and does not depend on Git Bash, PowerShell or cmd syntax. Only `snapshot.py` invokes `git` directly.
- **Git**: `snapshot.py` needs `git` on PATH. If it is missing, snapshots are skipped with a "git not found" message and the conversation is not blocked.
- **Disk layout**: the default snapshot location is on the system drive. Use `CLAUDE_SNAPSHOT_DIR` to put it on a different physical disk.
- **Timeouts**: `snapshot.py` caps `git add` at 25 seconds; very large projects are skipped rather than blocking. The example settings allow 30 seconds for the snapshot hook.
- **Antivirus and sync clients**: real-time scanning or cloud sync slows `git add`. Do not put the snapshot directory in a synced folder.
- **Privileges**: hooks run with the current user's privileges. Do not run everyday Claude Code sessions as Administrator, and do not put snapshots in a shared location.

## Security notes

**The permission router is not a sandbox.** It only removes prompts for read-only operations. It cannot stop:

- Side effects of nominally read-only programs.
- Arbitrary code inside interpreters, scripts or build output.
- Operations you approve yourself.
- `defaultMode: bypassPermissions`, which skips the permission flow entirely; the `PermissionRequest` hook does not run in that mode.

**Stay conservative.** Before widening `READ_ONLY_PROGRAMS`, read `check_program()` and confirm that the new program really is read-only. Do not add `python`, `node`, `bash` or `powershell` to the read-only list.

**Blacklists miss things.** The `bash_audit.py` regexes cover common accidents, not deliberate evasion. Use a container, VM or separate low-privilege account when you need real isolation.

**Logs may contain secrets.** `bash-audit.log` stores full commands, and `ops-log` stores operations and raw commands. Tokens, passwords and internal host names typed into a command end up in those logs. Treat `~/.claude` as private and redact logs before sharing.

**Snapshots are copies of your project.** Common secret files are excluded by name, but inline secrets can still be captured. Keep the snapshot directory private; do not publish or sync it.

**Install only trusted hooks.** Hooks are scripts that can execute arbitrary code on your machine. Read any `settings.json` and `.py` file you get from someone else before using it.

## Pre-publish check

```powershell
python tools/check_repo.py
```

By default it looks for secret-shaped values, `C:/Users/`-style local paths, binaries and oversized files. To check machine-specific paths or private terms, create `tools/private_patterns.local.txt` (one regex per line) and `tools/terms.local.txt` (one term per line), or point `CHECK_REPO_LOCAL_DIR` outside the repository. `*.local.txt` is git-ignored.

Tests:

```powershell
python -m unittest discover -s tests -v
```

They build JSON payloads in a temporary directory and verify allow, deny, audit and snapshot behavior without executing dangerous commands.

## License

Apache License 2.0, see `LICENSE`. Third-party components and services are listed in `NOTICE`.

This project is not affiliated with or endorsed by Anthropic.
