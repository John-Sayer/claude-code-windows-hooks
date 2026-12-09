# 安全策略

## 支持的版本

当前 `main` 分支接收安全修复。

## 报告漏洞

本项目不是沙箱，也不是安全产品；但权限路由、命令审计和快照仍可能有安全边界问题。

请不要在公开 Issue 中粘贴可利用细节、密钥、完整命令日志或快照内容。

优先使用 GitHub 的私密漏洞报告：

https://github.com/John-Sayer/claude-code-windows-hooks/security/advisories/new

如果该入口不可用，请开一个不含敏感信息的 Issue，说明需要私密渠道。

## 范围

- `permission_router.py` 把非只读命令误判为只读并自动放行；
- `bash_audit.py` 漏拦明显危险的命令，或把正常命令大量误杀；
- 密钥路径的读取、复制或写入绕过；
- `ops_log.py`、`snapshot.py` 默认把密钥或敏感内容写入日志/快照；
- `auto_title.py` 在未说明的情况下把聊天内容发送到外部接口；
- 依赖和构建链。

## 不在范围

- Claude Code 自身、操作系统权限、用户自己写的 `settings.json` 配置；
- 用户自己把日志、快照或密钥提交到公开仓库；
- 用户明确选择的外部标题接口及其服务条款。
