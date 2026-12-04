# Claude Code Windows Hooks

一组给 [Claude Code](https://claude.com/claude-code) 在 Windows 上用的本地钩子：减少重复的权限弹窗、拦截明显危险的命令、把操作记成人话、在改动前留影子快照、给会话自动起标题。

这不是 Anthropic 官方项目，也不是安全产品。

## 包含什么

| 文件 | 注册事件 | 作用 |
| --- | --- | --- |
| `hooks/permission_router.py` | `PreToolUse`、`PermissionRequest` | 只读命令链自动放行；工作区内写入自动放行；密钥路径拒绝 |
| `hooks/bash_audit.py` | `PreToolUse`（Bash） | 审计每条 Bash 命令；拦截近乎不可能是善意的危险模式；补敏感文件路径的漏 |
| `hooks/ops_log.py` | `PreToolUse`（Bash/Write/Edit 等） | 把会改变东西的操作翻成人话并落盘，标出能否撤销 |
| `hooks/snapshot.py` | `UserPromptSubmit` | 每轮对话前给项目拍一张独立 Git 影子快照 |
| `hooks/auto_title.py` | `UserPromptSubmit` | 会话没有标题时，用第一条消息生成短标题 |
| `settings.example.json` | — | 上述钩子的注册示例，合并进自己的 `settings.json` |
| `tools/check_repo.py` | — | 发布前检查密钥、本机路径、可选私有词 |

## 设计原则

- **失败方向更严格**：钩子解析异常、超时、遇到未知结构时不表态，落回 Claude Code 正常权限流程；不会因为脚本自己出错就放行。
- **只减少弹窗，不做沙箱**：`permission_router.py` 的目的是少按几次“允许”，不是限制 Claude Code 能做什么。真正的边界仍应写在 `settings.json` 的 `permissions.deny` 和操作系统权限里。
- **不静默**：权限决定、Bash 命令、操作日志都落盘；日志写失败也不影响主流程。
- **不擅自改命令**：被拦截就拒绝并说明理由，不改写命令后偷偷执行。
- **宁可漏，不可误杀**：`bash_audit.py` 只拦“几乎不可能是善意”的模式，其余交给正常权限流程。

## 安装

### 依赖

- Windows 10 或 Windows 11。
- Python 3.8 及以上。所有钩子只用标准库，不需要 `pip install`。
- Claude Code。
- Git。只有 `snapshot.py` 需要；没有 Git 时快照会跳过，其余钩子照常工作。

### 放置文件

把 `hooks` 目录复制到 Claude Code 的配置目录，例如：

```text
C:/Users/YOUR_NAME/.claude/hooks/
    permission_router.py
    bash_audit.py
    ops_log.py
    snapshot.py
    auto_title.py
```

### 注册钩子

打开自己的 `C:/Users/YOUR_NAME/.claude/settings.json`，把 `settings.example.json` 里的 `hooks` 合并进去。不要直接覆盖原有 `settings.json`。

示例里的事件和匹配器与脚本实际行为对应：

- `PreToolUse` 的 `Bash` 匹配器跑 `bash_audit.py`。
- `PreToolUse` 的 `Bash|Write|Edit|MultiEdit|NotebookEdit` 匹配器跑 `ops_log.py` 和 `permission_router.py`。
- `PermissionRequest` 的同一组匹配器再跑一次 `permission_router.py`。
- `UserPromptSubmit` 跑 `snapshot.py` 和 `auto_title.py`。

同一个事件注册多个钩子时，Claude Code 会汇总它们的决定；不要依赖脚本的执行顺序，拦截和放行分别由各自脚本负责。

Windows 路径注意事项：

- 钩子命令里用**绝对路径**，并把反斜杠写成正斜杠，例如 `C:/Users/YOUR_NAME/.claude/hooks/bash_audit.py`；这样在 JSON 里不用双写反斜杠，Claude Code 也能找到文件。
- 路径必须替换成你自己的用户名，示例里的 `YOUR_NAME` 不是占位符变量。
- 如果 `python` 不在 PATH，或指向 Microsoft Store 的别名，把命令改成 `py -3 ".../xxx.py"` 或 Python 的完整路径。
- 每个钩子都设了 `timeout`；机器慢或项目大时可以适当加大，但不要设成无限。

### 可选环境变量

| 变量 | 默认值 | 作用 |
| --- | --- | --- |
| `CLAUDE_HOOKS_DATA_DIR` | `%USERPROFILE%/.claude` | 日志、状态、默认快照目录的根 |
| `CLAUDE_SNAPSHOT_DIR` | `<数据目录>/snapshots` | 影子快照的裸仓库根目录 |
| `CLAUDE_SNAPSHOT_EXPORT_DIR` | `<数据目录>/snapshot-exports` | `snapshot.py export` 的导出目录 |
| `CLAUDE_TITLE_MODEL` | 空 | 自动标题使用的模型名 |
| `CLAUDE_TITLE_API` | 空 | 自动标题的 Python 接口文件路径 |
| `CLAUDE_TITLE_BASE_URL` | 空 | OpenAI 兼容接口的 base URL，例如 `https://host/v1` |
| `CLAUDE_TITLE_API_KEY` | 空 | HTTP 接口的 Bearer token |
| `CLAUDE_TITLE_TIMEOUT` | `8` | 自动标题最多等几秒，最大 25 |

可以在系统环境变量里设置，也可以写进 `settings.json` 的 `env` 段。注意 `settings.json` 是明文，API key 更建议放在用户环境变量里，不要提交到仓库。

### 验证

先单独喂一个空 JSON，确认脚本能启动、不报错：

```powershell
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/permission_router.py
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/bash_audit.py
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/ops_log.py
'{}' | python C:/Users/YOUR_NAME/.claude/hooks/auto_title.py
python C:/Users/YOUR_NAME/.claude/hooks/snapshot.py status
```

前四条没有输出、退出码为 0 是正常的。然后启动 Claude Code，用 `/hooks` 查看注册结果，再试一条只读命令和一条写文件操作。

## 每个钩子做什么

### permission_router.py

自动审批路由器，同时支持 `PreToolUse` 和 `PermissionRequest` 两种输出格式。

会放行：

- 读类工具：`Read`、`Glob`、`Grep`、`LS`、`NotebookRead`、`WebFetch`、`WebSearch`（前提是匹配器把这些工具也包含进来）。
- Bash：整条命令链每一段都是只读程序。解析器认得 `cd`/`pushd`/`popd`、`for`/`while`/`if`/`then`/`do`/`done` 等关键字、变量赋值、`$(...)` 与反引号命令替换、`2>&1` 和 `2>/dev/null` 这类重定向。
- 写入工具：`Write`、`Edit`、`MultiEdit`、`NotebookEdit`，且目标路径在会话工作目录内。

会拒绝：

- 路径命中密钥名单：`.env`、`id_rsa`、`id_ed25519`、`*.pem`、`secrets/`、`.ssh/`、`.aws/`、`.git-credentials`、`.credentials*`。
- Bash 命令里同时出现密钥路径和 `cat`、`cp`、`grep` 这类词（`cp .env.example .env` 这种只写入密钥路径的初始化除外）。

不表态（落回 Claude Code 正常权限流程）：

- 写重定向、进程替换、`case` 结构、`sed`、`awk`/`python`/`node`/`powershell` 等解释器。
- `git` 非只读子命令、`npm install`、`git push` 等。
- 工作目录外的写入。

显式不处理的写法一律不表态，所以最坏情况是多一次弹窗，不是多一次放行。每条决定写入 `permission-router.log`。

### bash_audit.py

Bash 命令审计器，只做两件事：

1. 命中危险模式就拒绝，例如递归删除根目录/家目录/当前目录全部、格式化磁盘、直接写裸设备、下载内容管道进 shell、`git reset --hard`、`git clean -xfd`、删除注册表项/服务/计划任务、关闭防火墙、fork bomb。
2. 绕过文件级规则的敏感文件读取：命令里同时出现敏感文件名和读类命令时拒绝，例如 `grep -r SECRET_KEY .` 把 `.env` 打出来。纯写/复制语义（`cp .env.example .env`）不拦。

每条 Bash 命令都写进 `bash-audit.log`，包括没拦的。日志是审计基线，不静默。

它是一张黑名单，不是安全边界。混淆写法、编码后的命令、自己写的脚本都可能绕过；不要把它当成“已经安全”的证明。

### ops_log.py

把操作翻译成人话，仅在会改变东西时显示一条 `systemMessage`，例如：

```text
CC ▸ [改] src/app.py（3 处替换）
     撤销：可从快照恢复（14:32 那张）
```

- 只读操作只落盘，不弹提示。
- 写文件、改文件、删除、联网、改系统分别标风险等级。
- “能否撤销”读取 `snapshot-state.json` 里当前项目的最近快照。
- 全量记录在 `ops-log/YYYY-MM-DD.jsonl`，包含原始 Bash 命令。
- 永不返回 `permissionDecision`，永不非 0 退出，不和 `bash_audit.py` 抢决定权。

### snapshot.py

影子快照。每次提交消息前，用独立裸仓库记录当前项目状态：

- 不碰项目自己的 `.git`，不产生额外 commit，不改分支。
- 默认存在 `%USERPROFILE%/.claude/snapshots`，可用 `CLAUDE_SNAPSHOT_DIR` 放到另一个盘。
- 每个项目一个裸仓库，只存变化的文件。
- 排除依赖目录、构建产物、大文件、日志，以及 `.env`、`*.pem`、私钥、`.ssh/`、`.aws/` 等密钥文件。
- 不快照家目录、盘符根目录、Windows 系统目录、`AppData`、数据目录自身、快照目录自身，也不快照包含这些目录的项目。

命令行用法：

```powershell
python snapshot.py now              # 立即拍一张
python snapshot.py list             # 最近 20 个快照
python snapshot.py status           # 当前项目快照状态
python snapshot.py export 3         # 导出第 3 个快照到导出目录
```

恢复方式是**导出副本**，不是直接回滚。直接回滚会再次覆盖文件，等于给第二次误操作机会；导出后自己比对、拷回。

快照是明文 Git 仓库，不加密。密钥文件按名字排除，但改名后的密钥、配置里的内联密钥仍可能被收录；快照目录要放在只有自己能读的位置。

### auto_title.py

会话没有标题时，用第一条用户消息生成 6 到 14 个字的标题，作为 `custom-title` 追加到会话 JSONL。

生成方式按顺序尝试：

1. `CLAUDE_TITLE_API` 指向的 Python 文件。文件需提供：

   ```python
   def chat(model, messages, max_tokens=40, think=False):
       return "标题文本", None
   ```

2. `CLAUDE_TITLE_BASE_URL` + `CLAUDE_TITLE_MODEL` 调用 OpenAI 兼容的 `POST {base}/chat/completions`。可选的 `CLAUDE_TITLE_API_KEY` 会作为 Bearer token 发送。
3. 两者都没有或调用失败：从第一条消息截一句，去掉“帮我”“请问”这类开头。

只在该会话没有标题时触发一次；生成失败会删标记，下一条消息再试。首条消息最多多等 `CLAUDE_TITLE_TIMEOUT` 秒。

两个注意点：

- 配了 HTTP 接口时，第一条用户消息会发送到你配置的服务；涉及敏感内容时不要启用，或改用本地接口。
- 它直接写 Claude Code 的会话 JSONL 格式。Claude Code 改格式后这个钩子可能失效；失效时删掉注册即可，不影响其他钩子。

## Windows 特性与限制

- **编码**：钩子显式把标准输入按 UTF-8 解码、标准输出重设为 UTF-8，避免中文在管道里变成乱码。Claude Code 的钩子协议本身是 UTF-8 JSON。
- **路径**：`settings.json` 里建议用正斜杠绝对路径。脚本内部用 `os.path` 处理盘符和反斜杠。
- **Shell**：命令解析全部由 Python 完成，不依赖 Git Bash、PowerShell 或 cmd 的语法差异；只有 `snapshot.py` 直接调用 `git`。
- **Git**：`snapshot.py` 需要 PATH 里有 `git`。找不到时快照跳过并返回“找不到 git”，不阻塞对话。
- **磁盘**：默认快照在用户配置目录，可能和系统盘同一块盘。要防盘坏，用 `CLAUDE_SNAPSHOT_DIR` 指到另一块物理盘。
- **超时**：`snapshot.py` 的 `git add` 有 25 秒上限，大项目会跳过而不是卡住；`settings.example.json` 给快照留了 30 秒。
- **杀毒/同步盘**：实时扫描或同步客户端会拖慢 `git add`；快照目录不建议放在会被云端同步的位置。
- **权限**：钩子以当前用户权限运行。不要以管理员身份跑日常 Claude Code，也不要把快照目录放到共享位置。

## 安全注意

**权限路由不是沙箱。** 它只是把“每次都要点允许”的只读操作自动放行，减少弹窗。它挡不住：

- 只读命令本身的副作用（例如某些程序读文件时也会写缓存）。
- 解释器、脚本、编译产物里的任意代码。
- 用户自己批准的操作。
- `defaultMode: bypassPermissions`：该模式跳过权限流程，`PermissionRequest` 钩子不会参与，路由器无从拦截。

**默认保守。** 想放宽时，先读 `READ_ONLY_PROGRAMS` 和 `check_program()`，确认新加的程序真的只读；不要把 `python`、`node`、`bash`、`powershell` 加进只读表。

**黑名单会漏。** `bash_audit.py` 的正则只覆盖常见事故，不覆盖刻意绕过。需要强隔离时用容器、虚拟机或单独的低权限账户。

**日志可能含敏感信息。** `bash-audit.log` 记录完整命令，`ops-log` 记录操作和原始命令；命令里如果出现 token、密码、内网地址，日志里也会有。`~/.claude` 目录要按私密数据处理，分享日志前先脱敏。

**快照是项目文件的副本。** 虽然按名字排除了常见密钥文件，仍可能有漏网的内联密钥。快照目录不要公开，不要提交到 Git，不要放到同步盘。

**只安装可信的钩子。** 钩子是能在你机器上执行任意代码的脚本；从别人那里拿到的 `settings.json` 和 `.py` 要先读一遍。

## 发布前检查

```powershell
python tools/check_repo.py
```

默认检查密钥形态、`C:/Users/` 形式的本机路径和二进制/大文件。要检查自己机器特有的路径或私有词，在 `tools/` 下建 `private_patterns.local.txt`（每行一个正则）和 `terms.local.txt`（每行一个词），或用 `CHECK_REPO_LOCAL_DIR` 指到仓库外。`*.local.txt` 已被 `.gitignore` 排除。

测试：

```powershell
python -m unittest discover -s tests -v
```

会在临时目录里构造 JSON 输入，验证放行、拒绝、审计和快照行为，不执行危险命令。

## 许可

Apache License 2.0，见 `LICENSE`。第三方组件与服务见 `NOTICE`。

本项目与 Anthropic 无隶属关系，未获得其背书。
