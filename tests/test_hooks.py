#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for the hooks. Only safe, read-only commands are used as fixtures."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOKS = os.path.join(ROOT, "hooks")
PY = sys.executable


def run_hook(script, payload, cwd=None, env=None, timeout=30):
    full_env = os.environ.copy()
    full_env.update(env or {})
    return subprocess.run(
        [PY, os.path.join(HOOKS, script)],
        input=json.dumps(payload, ensure_ascii=False),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        cwd=cwd or ROOT,
        env=full_env,
        timeout=timeout,
    )


def decision(proc):
    out = proc.stdout.strip()
    if not out:
        return None, ""
    data = json.loads(out)
    inner = data.get("hookSpecificOutput", {})
    if "permissionDecision" in inner:
        return inner["permissionDecision"], inner.get("permissionDecisionReason", "")
    block = inner.get("decision") or {}
    return block.get("behavior"), block.get("message", "")


class HookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cc-hooks-test-")
        self.addCleanup(self.tmp.cleanup)
        self.data = os.path.join(self.tmp.name, "data")
        self.project = os.path.join(self.tmp.name, "project")
        os.makedirs(self.project)
        self.env = {"CLAUDE_HOOKS_DATA_DIR": self.data}

    def router(self, tool, tool_input, event="PreToolUse", cwd=None):
        payload = {
            "hook_event_name": event,
            "tool_name": tool,
            "tool_input": tool_input,
            "cwd": cwd or self.project,
            "session_id": "test-session",
        }
        return run_hook("permission_router.py", payload, env=self.env)


class PermissionRouterTests(HookTest):
    def test_allow_read_only_command(self):
        proc = self.router("Bash", {"command": "ls -la"})
        self.assertEqual(decision(proc)[0], "allow", proc.stderr)

    def test_allow_read_only_chain(self):
        proc = self.router(
            "Bash",
            {"command": "cd src && git status --short | head -n 5 && echo done"},
        )
        self.assertEqual(decision(proc)[0], "allow", proc.stderr)

    def test_allow_write_inside_workspace(self):
        path = os.path.join(self.project, "notes.txt")
        proc = self.router("Write", {"file_path": path, "content": "x"})
        self.assertEqual(decision(proc)[0], "allow", proc.stderr)

    def test_pass_write_outside_workspace(self):
        path = os.path.join(self.tmp.name, "outside.txt")
        proc = self.router("Write", {"file_path": path, "content": "x"})
        self.assertIsNone(decision(proc)[0], proc.stderr)

    def test_deny_secret_read(self):
        proc = self.router("Bash", {"command": "cat .env"})
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_deny_secret_write(self):
        path = os.path.join(self.project, ".env")
        proc = self.router("Write", {"file_path": path, "content": "SECRET=1"})
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_compound_secret_write_not_allowed(self):
        proc = self.router("Bash", {"command": "touch .env && cat .env"})
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_pass_template_initialization(self):
        proc = self.router("Bash", {"command": "cp .env.example .env"})
        self.assertIsNone(decision(proc)[0], proc.stderr)

    def test_allow_reading_template(self):
        proc = self.router("Bash", {"command": "cat .env.example"})
        self.assertEqual(decision(proc)[0], "allow", proc.stderr)

    def test_deny_secret_copy_out(self):
        proc = self.router("Bash", {"command": "cp .env /tmp/backup"})
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_deny_template_inside_secret_directory(self):
        proc = self.router("Bash", {"command": "cat secrets/notes.example"})
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_dangerous_command_is_not_allowed_by_router(self):
        proc = self.router("Bash", {"command": "rm -rf /"})
        self.assertIsNone(decision(proc)[0], proc.stderr)

    def test_find_fprintf_not_allowed(self):
        proc = self.router("Bash", {"command": "find . -fprintf out.txt x"})
        self.assertNotEqual(decision(proc)[0], "allow", proc.stderr)

    def test_env_wrapper_blocks_command(self):
        proc = self.router("Bash", {"command": "env rm -rf build"})
        self.assertNotEqual(decision(proc)[0], "allow", proc.stderr)

    def test_env_wrapper_allows_read_only(self):
        proc = self.router("Bash", {"command": "env FOO=1 cat README.md"})
        self.assertEqual(decision(proc)[0], "allow", proc.stderr)

    def test_git_branch_delete_not_allowed(self):
        proc = self.router("Bash", {"command": "git branch -D main"})
        self.assertNotEqual(decision(proc)[0], "allow", proc.stderr)

    def test_git_branch_create_not_allowed(self):
        proc = self.router("Bash", {"command": "git branch foo"})
        self.assertNotEqual(decision(proc)[0], "allow", proc.stderr)

    def test_git_remote_set_url_not_allowed(self):
        proc = self.router("Bash", {"command": "git remote set-url origin https://example.com/x.git"})
        self.assertNotEqual(decision(proc)[0], "allow", proc.stderr)

    def test_git_config_injection_not_allowed(self):
        proc = self.router("Bash", {"command": "git -c diff.external=sh diff"})
        self.assertNotEqual(decision(proc)[0], "allow", proc.stderr)

    def test_secret_read_via_tac_denied(self):
        proc = self.router("Bash", {"command": "tac .env"})
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_secret_read_via_jq_denied(self):
        proc = self.router("Bash", {"command": "jq . .credentials.json"})
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_permission_request_output_shape(self):
        path = os.path.join(self.project, "README.md")
        proc = self.router("Read", {"file_path": path}, event="PermissionRequest")
        self.assertEqual(decision(proc)[0], "allow", proc.stderr)

    def test_invalid_json_exits_zero(self):
        proc = subprocess.run(
            [PY, os.path.join(HOOKS, "permission_router.py")],
            input="{not json",
            text=True,
            encoding="utf-8",
            capture_output=True,
            env={**os.environ, **self.env},
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")


class BashAuditTests(HookTest):
    def audit(self, command):
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": self.project,
            "session_id": "test-session",
        }
        return run_hook("bash_audit.py", payload, env=self.env)

    def test_deny_recursive_root_delete(self):
        proc = self.audit("rm -rf /")
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_deny_sensitive_file_read(self):
        proc = self.audit("grep -r SECRET_KEY .env")
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_template_env_read_is_not_denied(self):
        proc = self.audit("cat .env.example")
        self.assertNotEqual(decision(proc)[0], "deny", proc.stderr)

    def test_compound_command_cannot_hide_secret_read(self):
        proc = self.audit("touch x && cat .env")
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_cp_secret_out_is_denied(self):
        proc = self.audit("cp .env /tmp/backup")
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_jq_secret_read_is_denied(self):
        proc = self.audit("jq . .credentials.json")
        self.assertEqual(decision(proc)[0], "deny", proc.stderr)

    def test_pass_read_only_command(self):
        proc = self.audit("ls -la")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")

    def test_every_command_is_logged(self):
        self.audit("ls -la")
        log_path = os.path.join(self.data, "bash-audit.log")
        self.assertTrue(os.path.exists(log_path))
        with open(log_path, encoding="utf-8") as f:
            records = [json.loads(line) for line in f if line.strip()]
        self.assertTrue(any(r.get("command") == "ls -la" for r in records))


class OpsLogTests(HookTest):
    def test_read_only_is_silent_but_logged(self):
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "ls"},
            "cwd": self.project,
            "session_id": "test-session",
        }
        proc = run_hook("ops_log.py", payload, env=self.env)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")
        logs = os.listdir(os.path.join(self.data, "ops-log"))
        self.assertTrue(any(name.endswith(".jsonl") for name in logs))

    def test_write_operation_produces_message(self):
        path = os.path.join(self.project, "a.txt")
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": path, "content": "hello\n"},
            "cwd": self.project,
            "session_id": "test-session",
        }
        proc = run_hook("ops_log.py", payload, env=self.env)
        self.assertEqual(proc.returncode, 0)
        message = json.loads(proc.stdout)["systemMessage"]
        self.assertIn("CC", message)
        self.assertIn("a.txt", message)


class AutoTitleTests(HookTest):
    def setUp(self):
        super().setUp()
        self.env.update({
            "CLAUDE_TITLE_API": "",
            "CLAUDE_TITLE_BASE_URL": "",
            "CLAUDE_TITLE_API_KEY": "",
            "CLAUDE_TITLE_MODEL": "",
        })
        self.transcript = os.path.join(self.tmp.name, "session.jsonl")
        with open(self.transcript, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "user", "message": "hello"}) + "\n")

    def test_fallback_title(self):
        sys.path.insert(0, HOOKS)
        try:
            import auto_title
            title = auto_title.fallback("帮我检查一下仓库的权限路由脚本")
        finally:
            sys.path.remove(HOOKS)
            sys.modules.pop("auto_title", None)
        self.assertTrue(2 <= len(title) <= 20)
        self.assertNotIn("帮我", title)

    def test_hook_appends_custom_title(self):
        payload = {
            "hook_event_name": "UserPromptSubmit",
            "prompt": "帮我检查一下仓库的权限路由脚本",
            "transcript_path": self.transcript,
            "session_id": "test-session",
        }
        proc = run_hook("auto_title.py", payload, env=self.env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(self.transcript, encoding="utf-8") as f:
            text = f.read()
        self.assertIn('"type": "custom-title"', text)

    def test_existing_title_is_not_overwritten(self):
        with open(self.transcript, "a", encoding="utf-8") as f:
            f.write(json.dumps({"type": "custom-title", "customTitle": "已有标题"}) + "\n")
        with open(self.transcript, encoding="utf-8") as f:
            before = f.read()
        payload = {
            "hook_event_name": "UserPromptSubmit",
            "prompt": "另一条消息",
            "transcript_path": self.transcript,
            "session_id": "test-session",
        }
        run_hook("auto_title.py", payload, env=self.env)
        with open(self.transcript, encoding="utf-8") as f:
            after = f.read()
        self.assertEqual(before, after)


@unittest.skipUnless(shutil.which("git"), "git is required for snapshot tests")
class SnapshotTests(HookTest):
    def setUp(self):
        super().setUp()
        # AppData is deliberately blocked by snapshot.py, and tempfile defaults
        # to AppData on Windows. Use a temporary directory next to the repo.
        self.snap_tmp = tempfile.TemporaryDirectory(
            prefix="cc-hooks-snapshot-", dir=os.path.dirname(ROOT)
        )
        self.addCleanup(self.snap_tmp.cleanup)
        self.project = os.path.join(self.snap_tmp.name, "project")
        os.makedirs(self.project)
        self.snaps = os.path.join(self.tmp.name, "snaps")
        self.exports = os.path.join(self.tmp.name, "exports")
        self.env.update({
            "CLAUDE_SNAPSHOT_DIR": self.snaps,
            "CLAUDE_SNAPSHOT_EXPORT_DIR": self.exports,
        })

    def snapshot(self, *args):
        return subprocess.run(
            [PY, os.path.join(HOOKS, "snapshot.py"), *args],
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            cwd=self.project,
            env={**os.environ, **self.env},
            timeout=60,
        )

    def test_status_without_snapshot(self):
        proc = self.snapshot("status")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("无", proc.stdout)

    def test_snapshot_excludes_secret_files(self):
        with open(os.path.join(self.project, "a.txt"), "w", encoding="utf-8") as f:
            f.write("hello\n")
        with open(os.path.join(self.project, ".env"), "w", encoding="utf-8") as f:
            f.write("SECRET=1\n")
        proc = self.snapshot("now")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("[OK]", proc.stdout)
        repos = [
            os.path.join(self.snaps, name, "repo.git")
            for name in os.listdir(self.snaps)
        ]
        self.assertEqual(len(repos), 1)
        tree = subprocess.run(
            ["git", "--git-dir", repos[0], "ls-tree", "-r", "--name-only", "HEAD"],
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(tree.returncode, 0, tree.stderr)
        self.assertIn("a.txt", tree.stdout)
        self.assertNotIn(".env", tree.stdout)

    def test_export_snapshot(self):
        with open(os.path.join(self.project, "b.txt"), "w", encoding="utf-8") as f:
            f.write("data\n")
        self.assertEqual(self.snapshot("now").returncode, 0)
        proc = self.snapshot("export", "1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.path.isdir(self.exports))
        exported = [
            name for name in os.listdir(self.exports)
            if os.path.isdir(os.path.join(self.exports, name))
        ]
        self.assertEqual(len(exported), 1)
        self.assertTrue(os.path.exists(os.path.join(self.exports, exported[0], "b.txt")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
