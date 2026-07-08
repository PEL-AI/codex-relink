# Codex Relink

批量为 Codex（ChatGPT）账号续期 OAuth 会话的本地工具。导入一批账号 + 代理，跑一遍纯协议续期，导出可直接使用的 `sub2` JSON。

纯本地运行，带一个轻量 Web 面板。**只做续期（relink），不做注册、不做手机号验证、不接短信验证码** —— 流程若进到手机验证页会直接判失败并跳过。

## 特性

- **纯协议续期**：passwordless OAuth（PKCE + Sentinel PoW），不走密码
- **邮箱验证码自动读**：Outlook Graph API / IMAP 自动取 OTP
- **多进程 + 多出口**：内置 mihomo 运行时，每个 worker 绑不同代理节点，降低风控
- **浏览器兜底**：协议失败时可切 Playwright 浏览器流程（可选）
- **一键导出**：全部续期成功的账号导出为 `sub2` 格式 JSON
- **实时日志**：Web 面板实时看任务进度

## 目录结构

```
app.py              FastAPI 入口 / 路由
engine.py           批量编排：worker 池、单账号续期、日志、导出
accounts.py         账号库（SQLite）
sources.py          账号 & 验证码数据源（DB + Outlook OTP）
proxy.py            mihomo/clash 运行时，起本地代理
fingerprint.py      随机客户端指纹
core/
  session_renew.py  续期主流程（passwordless + PoW + OTP）
  challenge.py      Sentinel 工作量证明
  oauth_steps.py    OAuth 分步：authorize / 选会话 / 选工作区 / 换 code
  auth_export.py    组装并落盘 sub2 auth bundle
  helpers.py        底层辅助：JWT 解码 / cookie / trace 头 / 节流
browser/            Playwright 浏览器兜底
static/             Web 面板前端
```

## 安装

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# 浏览器兜底如需启用:
playwright install firefox
```

## 使用

```bash
uvicorn app:create_app --factory --host 127.0.0.1 --port 8000
```

打开 `http://127.0.0.1:8000`，然后：

1. **导入账号**：上传账号 `.txt`（每行一个账号，格式见下）
2. **导入代理**：上传 `clash.yaml` / `.json` / `.txt`
3. **选节点**：在「代理」页勾选可用节点，`进程数` ≤ 已选节点数
4. **开始续期**：点「续期」，实时看日志
5. **导出**：把已续期账号导出为 `sub2` JSON

### 账号导入格式

账号 `.txt` 每行一个账号，用 `----`（四个连字符）分隔，**4 段**（续期走 passwordless，只需邮箱凭据）：

```
邮箱----邮箱密码----邮箱client_id----邮箱refresh_token
```

- 邮箱四件套用于自动读取登录验证码（OTP）
- 兼容旧的 5 段格式（第 5 段账号密码可选，续期不使用）

## 说明

- **只续期不注册**：本工具不包含注册与短信接码逻辑
- **手机验证 = 失败**：进入手机号验证页直接判失败跳过
- **建议多出口**：不同节点分散请求，降低风控概率
- **账号凭据仅本地使用**：完成后写入本地 SQLite，不上传任何第三方

## License

MIT
