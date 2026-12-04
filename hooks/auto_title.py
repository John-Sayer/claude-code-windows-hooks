#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""会话自动命名钩子。

问题
----
Claude Code 自己会给会话生成 AI 标题，但有些界面（网页端、SDK 入口）在
会话刚开始、标题还没生成时，会先把第一句话当成标题显示；有的入口则完全
不生成标题。

做法
----
在 UserPromptSubmit 时检查当前会话记录：还没有标题，就用第一条用户消息
生成一个 6 到 14 个字的中文标题，作为 custom-title 写进会话 JSONL。
之后读取 custom-title 的界面显示的就是短标题。

标题从哪来（按顺序尝试）
------------------------
1. CLAUDE_TITLE_API 指向一个 Python 文件，文件里提供：
       chat(model, messages, max_tokens=40, think=False) -> (str, Any)
   适合接本地模型封装或已有 SDK。
2. CLAUDE_TITLE_BASE_URL + CLAUDE_TITLE_MODEL 调用 OpenAI 兼容接口
   POST {base}/chat/completions。
3. 两者都不可用或调用失败：从第一条消息里截一句（规则兜底）。

环境变量
--------
  CLAUDE_TITLE_MODEL       模型名；HTTP 方式必填
  CLAUDE_TITLE_API         Python 接口文件的绝对路径
  CLAUDE_TITLE_BASE_URL    OpenAI 兼容接口的 base URL，例如 https://host/v1
  CLAUDE_TITLE_API_KEY     HTTP 方式的 Bearer token，可选
  CLAUDE_TITLE_TIMEOUT     最多等几秒，默认 8，最大 25

只在该会话没有标题时触发一次；失败会删掉标记，下一条消息再试。
生成在钩子进程内完成，首条消息最多因此多等 CLAUDE_TITLE_TIMEOUT 秒。
"""

import concurrent.futures
import importlib.util
import json
import os
import re
import sys
import urllib.request

MAX_TITLE = 20
READ_BYTES = 300000

TITLE_PROMPT = """根据用户的第一条消息，给这个对话起一个中文标题。
要求：
- 6 到 14 个字
- 说清用户在做什么事，用名词短语
- 不要引号、句号、书名号
- 不要出现“用户”“对话”“请问”这类词
- 只输出标题本身

用户第一条消息：
{message}"""


def env(name):
    return (os.environ.get(name) or "").strip()


def has_title(path):
    """会话记录里是否已经有标题。读不到文件时返回 False，交给 worker 再试。"""
    try:
        with open(path, "rb") as f:
            data = f.read(READ_BYTES)
    except OSError:
        return False        # 文件还没建好，交给 worker 处理
    markers = (
        b'"type":"ai-title"', b'"type": "ai-title"',
        b'"type":"custom-title"', b'"type": "custom-title"',
        b'"type":"topic"', b'"type": "topic"',
    )
    return any(k in data for k in markers)


def clean(title):
    t = (title or "").strip().strip("\"'“”‘’《》 ")
    t = re.split(r"[\r\n]", t)[0].strip()
    t = t.rstrip("。.!！?？,，;；:：")
    if len(t) > MAX_TITLE:
        t = t[:MAX_TITLE]
    return t


def fallback(text):
    """模型不可用时的退路：取第一句话里有实义的开头片段。"""
    t = re.split(r"[。！？!?\n]", text.strip(), 1)[0]
    t = re.sub(r"^(请问|话说|那个|我想|帮我|麻烦|你好|嗨)[，,：:\s]*", "", t)
    t = re.sub(r"[，,、\s]+", " ", t).strip()
    return clean(t[:14])


def _load_api(path):
    api_dir = os.path.dirname(os.path.abspath(path))
    if api_dir not in sys.path:
        sys.path.insert(0, api_dir)
    spec = importlib.util.spec_from_file_location("claude_title_api", path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _from_python_api(prompt):
    path = env("CLAUDE_TITLE_API")
    if not path:
        return ""
    try:
        module = _load_api(path)
        out = module.chat(
            env("CLAUDE_TITLE_MODEL"),
            [{"role": "user", "content": prompt}],
            max_tokens=40,
            think=False,
        )
        if isinstance(out, (tuple, list)):
            out = out[0]
        return str(out or "")
    except Exception:
        return ""


def _from_http(prompt):
    base = env("CLAUDE_TITLE_BASE_URL").rstrip("/")
    model = env("CLAUDE_TITLE_MODEL")
    if not base or not model:
        return ""
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 40,
        "temperature": 0.2,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    key = env("CLAUDE_TITLE_API_KEY")
    if key:
        headers["Authorization"] = "Bearer " + key
    request = urllib.request.Request(
        base + "/chat/completions", data=body, headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=6) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
        content = data["choices"][0]["message"]["content"]
        if isinstance(content, list):
            content = "".join(
                part.get("text", "") for part in content if isinstance(part, dict)
            )
        return str(content or "")
    except Exception:
        return ""


def generate(text):
    prompt = TITLE_PROMPT.format(message=text[:1200])
    title = clean(_from_python_api(prompt))
    if not (2 <= len(title) <= MAX_TITLE):
        title = clean(_from_http(prompt))
    if 2 <= len(title) <= MAX_TITLE:
        return title
    return fallback(text)


def generate_limited(text, seconds=None):
    """模型调用最多等几秒，超时立刻用规则提炼，避免卡住消息提交。"""
    if seconds is None:
        try:
            seconds = float(env("CLAUDE_TITLE_TIMEOUT") or 8)
        except ValueError:
            seconds = 8.0
    seconds = max(1.0, min(seconds, 25.0))
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(generate, text).result(timeout=seconds)
    except Exception:
        return fallback(text)
    finally:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except TypeError:           # Python 3.8 没有 cancel_futures
            pool.shutdown(wait=False)


def worker(transcript, session_id, text):
    marker = transcript + ".autotitle"
    try:
        if has_title(transcript):
            return
        title = generate_limited(text)
        if not title:
            return
        if has_title(transcript):      # 生成期间 Claude Code 自己写了标题，就让给它
            return
        line = json.dumps({"type": "custom-title", "customTitle": title, "sessionId": session_id},
                          ensure_ascii=False)
        with open(transcript, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    finally:
        try:
            os.remove(marker)          # 成功或失败都不留标记；失败时下一条消息还能重试
        except OSError:
            pass


def main():
    if len(sys.argv) >= 5 and sys.argv[1] == "--worker":
        worker(sys.argv[2], sys.argv[3], sys.argv[4])
        return

    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        payload = json.loads(raw or "{}")
    except Exception:
        return
    text = (payload.get("prompt") or "").strip()
    transcript = payload.get("transcript_path") or ""
    session_id = payload.get("session_id") or ""
    if not text or not transcript or not session_id:
        return
    # 系统注入的消息（命令回执、任务通知等）不参与命名
    if text.startswith("<") or text.startswith("[Request interrupted"):
        return
    if has_title(transcript):
        return

    marker = transcript + ".autotitle"
    if os.path.exists(marker):
        return
    try:
        with open(marker, "w", encoding="utf-8") as f:
            f.write(str(int(os.path.getmtime(transcript) if os.path.exists(transcript) else 0)))
    except OSError:
        return

    worker(transcript, session_id, text[:2000])


if __name__ == "__main__":
    main()
