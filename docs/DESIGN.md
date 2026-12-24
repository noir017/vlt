# vlt — 设计说明

`vlt` 是给自动化 agent 用的 Vaultwarden 命令行客户端：读写、查找密码，默认不把明文带进命令行、日志和临时文件。

## 非目标

- 不做交互式 TUI、不做浏览器插件、不做多用户组织管理。
- 不实现 Bitwarden 全协议（attachments、sends、organizations、emergency access 一律不做）。
- 不做常驻服务、不做离线读取：本地缓存超过 60 秒没向服务端确认过就不能直接用。

## 使用面

```
vlt get <name>|--id <id> [--field password|username|totp|totp-secret|uri|notes|name] [--stdout] [--json]
vlt set <name> [--username U] [--uri U]
               [--password-stdin | --password-file F | --generate [--length N]]
               [--note-stdin | --note-file F] [--type login|note] [--folder agent]
vlt ls [query] [--json] [--folder F]
vlt find <query> [--json]
vlt mv <name> <new> [--folder F] [--json]
vlt rm <name>... [--yes]
vlt restore <name>... | --id <id>
vlt trash [--json]
vlt run --env KEY=<name>.<field> [--env ...] -- <command> [args...]
vlt doctor
vlt lock
```

约定：

- `<name>` 是条目名，默认落在 folder `agent` 下，命名 `用途/系统`（如 `svc/gitea`、`api/newapi`）。
- `get` 默认只打印元信息，机密字段打码。`--field` 输出单值；机密字段在 stdout 为 TTY 时拒绝执行，需 `--stdout` 或 `--reveal` 显式要求。
- `--json` 输出结构化结果；不含机密，除非同时给 `--stdout`。
- `rm` 只做软删除进垃圾箱（Vaultwarden 是 `PUT /ciphers/<id>/delete`），工具不提供永久删除；垃圾箱条目不会出现在 `ls`/`find`/`get` 里，要 `--trash`。彻底清理留给 Vaultwarden 管理端或服务端的自动清理策略。
- `set` 按名字 upsert：存在则更新给定字段，不存在则新建；未给的字段保持原值。显式给了来源但内容为空（如 `printf '' | vlt set x --password-stdin`）表示清空该字段。
- `ls --json`、`get --json`、`set --json` 都带条目 id，便于后续按 id 操作。
- `run` 把值注入子进程环境变量，不落 argv，透传 stdin/stdout/stderr 与退出码；`<name>` 不带字段时默认取 password。
- 退出码：0 成功，1 通用错误，2 用法错误，3 未找到，4 认证失败，5 网络/服务错误。

## 泄漏面与对策

| 面 | 对策 |
|---|---|
| 进程命令行 `ps` | 机密只能从 stdin、600 权限文件或 `--generate` 进入；任何命令都不接受明文密码参数 |
| 终端回显 | 机密字段默认打码；`--field password/totp/notes` 在 TTY 下拒绝，需 `--reveal` |
| shell 历史 | 文档只给管道用法；工具本身不提示输入明文 |
| 日志/报错 | 不写日志文件；错误信息对已解析的机密做字符串替换后再输出 |
| 本地落盘 | 不写机密明文；会话 token 与公开的 KDF 参数一起缓存，TTL 15 分钟；sync 响应原样缓存，机密仍是密文，但邮箱和 0.5.0 及更早版本写入的 URI 是明文。均为 600 权限，`vlt lock` 可清 |
| 子进程 | `run` 走环境变量，不走参数 |
| 文件权限 | 启动时检查配置文件与所在目录权限，不合规直接退出 |

## 配置

读环境文件（默认 `~/.secrets/vlt.env`，可用 `VLT_CONFIG` 覆盖），三个键：

```
BW_SERVER=https://vault.example.com
BW_EMAIL=agent@example.com
BW_PASSWORD=...
```

允许 `VLT_PASSWORD_FILE` 指向单独的主密码文件。权限必须是 600/400，目录 700。

## 协议要点（对照 Vaultwarden 2026.6.0 实测）

- 登录取参：`POST /identity/accounts/prelogin`，body `{"email":"..."}` → `Kdf`、`KdfIterations`。
- 派生：
  - `masterKey = PBKDF2-SHA256(password, lower(email), iterations, 32)`
  - `masterPasswordHash = base64(PBKDF2-SHA256(masterKey, password, 1, 32))`
  - `encKey = HMAC-SHA256(masterKey, "enc" || 0x01)`，`macKey = HMAC-SHA256(masterKey, "mac" || 0x01)`
  - 注意是 **HKDF-Expand**，不做 Extract；用 RFC 5869 的完整 HKDF 会得到不同的键。
- 登录：`POST /identity/connect/token`，form：`grant_type=password`、`username`、`password=<masterPasswordHash>`、`scope=api offline_access`、`client_id=cli`、`deviceType=8`、`deviceIdentifier=<uuid>`、`deviceName=vlt`。
- 用户密钥：登录响应 `Key`（EncString）用拉伸后的主密钥解密，得到 64 字节（前 32 加密、后 32 MAC）。
- EncString：`2.<b64 iv>|<b64 ciphertext>|<b64 mac>`；AES-256-CBC + PKCS7；MAC = HMAC-SHA256(macKey, iv || ciphertext)。
- 账号信息：`GET /api/accounts/profile`，拿 `id`（uuid，用于 `encryptedFor`）。
- 条目：
  - 列表/同步：`GET /api/sync`（一次拿 profile、folders、ciphers）或 `GET /api/ciphers`。
  - 新建：`POST /api/ciphers`；更新：`PUT /api/ciphers/<id>`；删除：`DELETE /api/ciphers/<id>`。
  - 请求体必须带 `"encryptedFor": "<账号 uuid>"`，缺失或为 null 会 422。这是 2025 版官方 CLI 写不进去的原因。
  - login 条目形如 `{"type":1,"name":enc,"notes":enc,"favorite":false,"reprompt":0,"folderId":null,"organizationId":null,"encryptedFor":uid,"login":{"uris":[{"uri":"..."}],"username":enc,"password":enc,"totp":enc|null}}`。
  - 条目可带 `key`：账号 key 包裹的 64 字节条目密钥（同样是 type 2 EncString）。有 `key` 时 name、notes、login 各字段都用条目密钥加解密；没有则回退账号 key。网页版新建的条目都带 `key`。
  - vlt 新建条目默认生成条目密钥；更新无 `key` 的旧条目时把整条 EncString 重加密迁移。组织共享条目的 RSA 包裹（类型 4/7）不支持。
- 文件夹：`GET /api/folders`，`POST /api/folders` body `{"name": enc}`。
- TOTP：`login.totp` 可能是 `otpauth://` URI 或裸 base32；按 RFC 6238（SHA1、6 位、30 秒）计算。
- 缓存 sync 响应（`session.vault.json`）：全库有几百 KB，高延迟链路上每条命令重下一遍，光 TCP 慢启动就要好几个 RTT。
  - 先 `GET /api/accounts/revision-date`（毫秒时间戳），与缓存一致才用；查询失败直接报错，不拿旧数据顶替。
  - 60 秒内确认过的，`get`/`ls`/`find`/`trash`/`run` 直接用，不再询问；`--fresh` 强制询问。代价是别处的改动最多晚 60 秒看到。`get`/`run` 找不到条目时会询问一次再下结论。
  - 写命令一律先询问：更新是整条写回，拿旧条目改会覆盖别处的改动。写请求发出后留一个 `.written` 标记，早于它确认的缓存都要重新询问。不用删缓存的办法，因为并发的读进程可能把旧内容又存回来。
  - 确认时间就是缓存文件的 mtime。
  - 条目和文件夹的增、改、移、删都会更新它（对照 Vaultwarden 1.37.4 源码），但顺序是先更新版本号、再写数据。写到一半时 sync 会拿到旧数据配新版本号，所以版本号距今不足 10 秒（按服务端时钟）时只用不存。
- 主密钥推导（60 万次 PBKDF2，约 0.15 秒）是本地耗时的大头，与 revision-date 请求并行。推导结果不落盘：它和密文放在一起就等于明文库。
- 限流：登录与 prelogin 接口有按 IP 的限流（429）。同一次调用内复用 token；跨调用用 token 缓存，KDF 参数随缓存落盘，命中时不再请求 prelogin。

## 代码结构

```
cmd/vlt/main.go        命令解析、TTY 判定、输出
internal/vw/           API 客户端：prelogin / login / sync / ciphers / folders
internal/crypt/        派生与 EncString 编解码
internal/secret/       配置读取、权限检查、脱敏
internal/store/        名称索引、upsert、搜索
internal/totp/         RFC 6238
```

只依赖标准库和 `golang.org/x/crypto`（PBKDF2 与 Argon2id）。

## 发布

- Go 1.26+，`CGO_ENABLED=0`，纯静态二进制。
- GitHub Actions：push/PR 跑 gofmt、vet、test、build；打 `v*` 标签跑 GoReleaser 出全平台产物（linux/darwin/windows/freebsd/openbsd/netbsd × amd64/arm64/386/armv6/armv7/mips/mipsle/mips64/mips64le/ppc64le/s390x/riscv64/loong64，按 Go 实际支持矩阵取舍）。
- 产物：tar.gz / zip、sha256 校验和、CHANGELOG。

## 安全模型（写进 README）

- 主密码文件即最高权限；文件 600、目录 700，谁读得到谁就拥有这个库。
- 服务端默认走 HTTPS；纯 HTTP 只用于可信内网。
- token 缓存最长 15 分钟过期；sync 缓存不过期，靠版本号失效。`vlt lock` 两个一起清除。
- 本工具不防同机同用户的进程——同一 uid 的进程本来就能读配置文件。
