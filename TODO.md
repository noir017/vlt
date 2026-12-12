# TODO

- [ ] [P1] 修复 HTTP 响应体读流吞错并补齐重试 — 校验 `io.ReadAll` 错误与 >8MB 截断，归类网络错误，并为 `Prelogin`/`Sync` 补 429（读 `Retry-After`）与瞬时错误重试（出处：`internal/vw/client.go:98-111,195-204`）
- [ ] [P1] 修复 session 缓存并发写入竞态 — `SaveCache` 改用同目录 `os.CreateTemp` 原子替换（出处：`internal/secret/cache.go:79-83`）
- [ ] [P2] 同步文档与 `Makefile` ldflags — 更正 `docs/DESIGN.md` 中的 `VLT_PASSWORD_FILE`（实为 `BW_PASSWORD_FILE`）与旧默认 folder 描述，删去 `README.md` 重复示例，给 `Makefile` 补版本注入（出处：`docs/DESIGN.md:17,31,62`、`README.md:64,76`、`Makefile:4`）
