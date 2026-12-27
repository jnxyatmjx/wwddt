# wxdt 决策记录

日期：2026-12-27。Hong 已拍板，覆盖 DESIGN.md 中相应推荐/未决项。

## 已定

- 语言：**C++**（不用 Rust）。CMake 构建，Linux + Windows，Windows 为首个真实环境验收平台；Muse 在远程 Linux 服务器上跑构建与测试，Hong 在 Windows 上跑测试。
- 平台：Linux + Windows，不做 macOS。
- 范围：只做聊天/联系人/媒体；朋友圈、收藏、公众号不做。
- 实时：watch/SSE 增量推送必备。
- 展示：CLI/REST 先行，Web UI 后置。
- 联网：不联网补媒体，完全离线；本地缺失媒体显式标记。
- 密钥：导入版先行；自动取钥后面单独补设计与实现，预留 KeyProvider 接口。
- 代码编写：agy Gemini 4 Carbon High（gemini-4-carbon-high）分阶段编写，Muse 独立验证（构建 + ctest + diff 审查）后汇报。

## 采用 DESIGN.md 第 10 节默认值的未决项

- REST 鉴权：Bearer token（0600 文件）；未来浏览器 SSE 预留一次性登录 URL → HttpOnly+SameSite=Strict cookie；token 不进查询串。
- 导出格式优先级：NDJSON > HTML > Markdown > CSV。
- store.db：默认不加密，目录 0700/仅当前用户 ACL，doctor 提示全盘加密；提供 --encrypted-store 开关（后续阶段）。
- 明文镜像策略：默认 persist，提供 ephemeral/memory 开关。
- 事件日志保留：7 天或 100 万条取先到者，超出走 sync.reset。
- 撤回消息：保留已同步原文并标记 revoked，默认展示标签可展开；导出默认包含并标注，可配置不导出原文。
- 全量对账：每 60 分钟一次，serve/watch 启动时执行一次，空闲执行。
- 多账号 watch：支持，每账号单写者流水线、共享事件总线；默认只 watch 最近活跃账号。
- 语音转码：预览 OGG/Opus，导出可选 WAV。
- 依赖许可：仅宽松许可（MIT/Apache/BSD）；媒体阶段前做许可审计。

## C++ 落地约束（覆盖 DESIGN.md 3.1）

- C++17（MSVC 与 g++ 均稳定支持），CMake ≥3.20，目标 wxdt_core（静态库）+ wxdt（CLI）+ 测试。
- 依赖最小化：OpenSSL libcrypto（AES-256-CBC、HMAC-SHA512、PBKDF2、SHA-512）；SQLite3（FTS5 需在后续阶段确认构建包含）。CMake 用 find_package 查找，Windows 侧预期 vcpkg 提供；找不到时给出清晰报错与安装提示，不静默下载不明来源二进制。
- 平台差异隔离在 platform 层：路径、权限（POSIX 0600/0700 vs Windows ACL/DPAPI）、文件共享打开模式、文件监听。Windows 代码必须在 #ifdef _WIN32 内且语法自洽（本机无 MSVC，只能靠审查 + Hong 在 Windows 编译验证）。
- 密钥材料使用后清零（OPENSSL_cleanse / SecureZeroMemory / explicit_bzero 按平台）。
- 不引入 JSON/HTTP 大型框架到核心库；后续阶段再选（须宽松许可、单文件可分发）。
