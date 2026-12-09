# 贡献指南

## 报告问题

在 Issue 中说明：

- Windows 版本、Python 版本和 Claude Code 版本；
- 触发问题的钩子、事件和匹配器；
- 最小工具输入或命令；删除密钥、令牌、私人路径和聊天内容；
- 期望结果、实际结果和相关日志；
- 是否能稳定复现。

不要提交真实 `settings.json`、API key、完整命令日志或快照内容。

## 提交修改

1. Fork 仓库并从 `main` 创建分支。
2. 保持改动聚焦，一个 PR 解决一个问题。
3. 不引入第三方运行时依赖；钩子只使用 Python 标准库。
4. 修改 `permission_router.py`、`bash_audit.py`、`ops_log.py`、`snapshot.py` 或 `auto_title.py` 后运行：

```powershell
python -m unittest discover -s tests -v
python tools/check_repo.py
```

5. 在 PR 中说明改动、测试结果和安全影响。

## 安全相关改动

- 放宽或收紧 `permission_router.py` 的放行规则时，补对应测试。
- 修改 `bash_audit.py` 的危险模式时，说明误杀和漏拦的取舍。
- 不要让钩子静默失败后放行；解析异常、超时和未知结构应落回 Claude Code 正常权限流程。
- 不要让日志、错误信息或快照默认包含密钥内容。

## 代码风格

- 保持现有模块边界：权限路由、命令审计、操作日志、快照、自动标题各自独立。
- 不提交 `settings.json`、`*.local.json`、`*.local.txt`、日志、快照或密钥。
- 修改 README 时，同步更新 English README。

## 许可

提交的贡献按 Apache License 2.0 授权。
