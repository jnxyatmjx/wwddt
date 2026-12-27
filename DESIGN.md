# wxdt：微信 4.x 本地聊天数据工具 — 架构设计文档

> 作者：系统架构组（为 Hong 定制）  
> 状态：架构设计稿 v1（不含代码）  
> 适用平台：Linux、Windows（**不支持 macOS，也不为其做设计**）  
> 工具代号：`wxdt`（WeChat Data Tool，暂定名，可改）

---

## 0. 定位与边界

**做什么**：读取 Hong 本人电脑上桌面微信 4.x 已经同步到本地的聊天、联系人、会话、媒体数据，用于个人备份、检索、展示和导出。

**严格边界（全部为硬约束）**：

| 约束 | 含义 |
|---|---|
| 只读本人本地数据 | 只处理本机 `xwechat_files/` 下当前用户自己的账号目录 |
| 不收发消息 | 无任何发送、回执、已读等写回行为 |
| 不模拟网络协议 | 不实现、不调用任何微信私有协议 |
| 不修改源数据 | 源库、WAL、媒体文件只读；不对源库调用 SQLite 打开（避免产生 `-shm`/锁/checkpoint） |
| 数据默认不出本机 | 本地服务只绑定回环地址；不联网补媒体；无遥测 |
| 范围 | 仅聊天/联系人/会话/群聊/媒体。朋友圈、收藏、公众号**不做**，只在 Source 适配层留扩展点 |
| 密钥 | 只做"导入 + 安全存储 + 验证"；自动取钥不在本设计内，只预留 `KeyProvider` 接口位 |

与 wx-cli、wxkit 定位一致；本设计不依赖它们的代码，但兼容"从它们导出密钥后导入"的工作流。

**文档约定**：凡标注 **【需探查】** 的内容，表示来自公开社区工具的观测或合理推测，尚未在 Hong 的真实环境上核实；实现前必须用第 7.3 节的探查方法确认，不得写死。

---

## 1. 知识点清单

每项给出"是什么 / 为什么重要 / 难点"。

### 1.1 SQLCipher 4 页格式（已核实）

- **是什么**：页大小 4096。每页布局：`[0,4016)` AES-256-CBC 密文；`[4016,4032)` 16 字节 IV；`[4032,4096)` 64 字节 HMAC-SHA512。第一页的前 16 字节是明文 salt（取代了 SQLite 文件头的位置），所以第一页实际密文区间为 `[16,4016)`。尾部 80 字节（IV+HMAC）即 SQLite 头里声明的 reserve 区。
- **重要性**：这是整条链路的地基；任何偏差都会导致整库不可读。
- **难点**：
  - 第一页与其他页的密文起点不同；还原时要把前 16 字节写回 `"SQLite format 3\0"`。
  - 解密后需把 reserve 区（每页最后 80 字节）清零，并保持 SQLite 头中 reserve 字节数与之一致（保留 80 即可，SQLite 能正常读带 reserve 的页），否则 `integrity_check` 会报异常。
  - 页大小理论上可能被改；需从参数探测而非写死（以 4096 为默认、对不上时报错而不是猜）。

### 1.2 KDF 与密钥形态（已核实）

- `enc_key = PBKDF2-HMAC-SHA512(passphrase, salt, 256000, 32)`
- `mac_key = PBKDF2-HMAC-SHA512(enc_key, salt XOR 0x3a(逐字节), 2, 32)`
- 两种密钥形态：
  - **passphrase 型**：用户提供原始口令，需跑 256000 轮 PBKDF2（单次约数百毫秒，必须缓存派生结果）。
  - **raw 型**：用户提供已派生的 32 字节 `enc_key`（常见文本形态为 64 位十六进制，也可能附带 salt 成 96 位十六进制），只需跑 2 轮派生 `mac_key`。
- **重要性**：形态弄错会表现为"密钥错误"，用户难以分辨。
- **难点**：导入时自动判别形态——对两种解释分别做首页 HMAC 验证，哪个通过就是哪个；都不通过则拒绝导入。密钥与 salt 的对应关系不可假设"整个账号一把"【需探查】，存储按 salt 建索引，一把密钥可匹配多个库。

### 1.3 页级 HMAC 验证（已核实）

- HMAC-SHA512(mac_key, 页密文区 ‖ IV ‖ 页号小端 4 字节)，与页尾 64 字节比较。第一页的输入从偏移 16 开始。
- **重要性**：①密钥验证（只需首页，无需整库解密）；②检测撕裂页（读取时被并发写入）；③**零解密的变更检测**——页尾 HMAC 天然是该页内容摘要，增量时比对 HMAC 即可知道哪些页变了，只解密变更页。
- **难点**：WAL 帧中的页同样带 HMAC，页号取帧头中的页号。

### 1.4 WAL 语义（SQLite 标准，已核实）

- 微信使用 WAL 模式，最新数据常只在 `.db-wal` 中，主库尚未 checkpoint。
- WAL 头 32 字节：magic（`0x377f0682`/`0x377f0683`，决定校验和字节序）、版本、页大小、checkpoint 序号、salt-1、salt-2、校验和。
- 帧头 24 字节：页号、"提交后数据库页数"（非 0 即 commit 帧）、salt-1、salt-2、累积校验和 ×2；其后是一整页（此处为 SQLCipher 加密页）。
- 有效帧判定：帧头 salt 与 WAL 头一致 **且** 累积校验和链连续。回放规则：只取到**最后一个 commit 帧**为止，同一页号以最后一次出现为准。
- **难点**：
  - 校验和是对**密文页**计算的，可在解密前完成链校验。
  - WAL 被微信 checkpoint 后会重置（salt 变化、从头覆写），旧帧残留在文件尾部但 salt 不符，必须被丢弃。
  - 不使用 `-shm`（它是微信进程的共享内存索引，读它没有意义且有锁语义风险），自建页号→帧索引。
  - 最后一个 commit 帧之后的帧属于未提交事务，绝不能回放。

### 1.5 快照一致性（已核实问题，方案为本设计）

- 读取期间微信可能写主库、追加 WAL 或执行 checkpoint。
- 方案：**指纹前后核对 + 重试**。指纹 = 主库（大小、mtime、首页 salt）+ WAL（大小、mtime、WAL 头 salt 与 checkpoint 序号）。读前取指纹 → 读主库与 WAL 全部所需字节到内存/影子文件 → 读后再取指纹；不一致则退避重试（默认最多 5 次，退避 50ms→800ms）。
- 额外防线：每页 HMAC 校验失败视为撕裂，触发重试；WAL 尾部撕裂帧因校验和断链自然被截掉。
- **难点**：Windows 上 NTFS 对仍被打开的文件 mtime 可能延迟更新，因此指纹不能只依赖 mtime，必须包含大小与 WAL 头字节（见 7.1、10）。Windows 打开源文件必须使用允许他人读/写/删除的共享模式，不得阻塞微信。

### 1.6 微信表结构与分片【需探查】

- 已核实：消息分片 `message/message_*.db`、`contact/contact.db`、`session/session.db`、`message/message_fts.db`，以及媒体映射相关库。
- 社区工具观测（均需探查）：
  - 消息分片中每个会话一张表，表名形如 `Msg_<md5(会话 username)>`；分片内可能存在 `Name2Id` 一类的 username↔整数 id 映射表，用于群消息发送者。
  - 消息内容列可能对部分行做了压缩（社区提到 zstd）；群消息发送者可能以内容前缀或独立列表达。
  - 分片的划分依据（按时间？按容量？）未知。
  - 联系人表含 username、别名、备注、昵称、头像 URL 等；群成员可能在联系人库中的独立表。
  - 会话表含会话 username、最后消息摘要、时间、未读等。
- **重要性**：决定 Schema 适配层的全部工作量，也是版本升级最易坏的层。
- **难点**：不能写死；采用"运行时探查 + 声明式映射 + 指纹锁定"（第 7 节）。

### 1.7 消息类型编码【部分需探查】

- 微信历史上通用的类型码（社区广泛使用）：1 文本、3 图片、34 语音、42 名片、43 视频、47 表情、48 位置、49 应用消息（链接/文件/小程序/引用/转账等，靠内部 XML 子类型区分）、50 通话、10000 系统、10002 系统/撤回类。
- 4.x 中类型列可能是 64 位整数、高 32 位携带子类型【需探查】。
- **重要性**：决定展示与导出的语义正确性。
- **难点**：类型 49 的子类型在 XML 内（`appmsg/type` 一类字段）【需探查】；未知类型必须保留原始值并降级为 `Unknown`，不能丢消息。

### 1.8 媒体格式【需探查】

- 图片：本地 `.dat` 文件（缩略图/原图/高清图可能有不同后缀），微信 4.x 的 `.dat` 社区报告有带版本头、需要独立图片密钥的格式；旧格式为单字节 XOR。需要独立密钥的部分属于"密钥获取"，本设计只提供媒体密钥导入接口，无密钥时标记 `locked`。
- 语音：可能以 SILK 编码 blob 存于媒体相关库中【需探查】，需转码（SILK→PCM→WAV/OGG）。
- 视频：通常为本地 mp4 + 缩略图，多为明文【需探查】。
- 文件：本地附件目录下保留原文件名【需探查】。
- 媒体映射库（如 hardlink 一类）记录 md5→相对路径【需探查】。
- **重要性**：媒体是"真实数据展示"体验的大头；且大量媒体本地不存在（未下载、已清理）。
- **难点**：路径推导规则版本相关；缺失与锁定必须显式建模，而不是静默失败。

### 1.9 FTS（已核实问题）

- `message_fts.db` 使用微信私有分词器；标准 SQLite 对其整库 `integrity_check` 或 FTS `MATCH` 会因找不到分词器而报错，但普通表（含 FTS 影子表）可按普通表读取。
- **决策影响**：不依赖微信 FTS 做检索；自建索引（3.5）。微信 FTS 仅作为可选参考数据源，且对其整库检查要豁免。

### 1.10 平台差异（Linux / Windows）

| 维度 | Linux | Windows |
|---|---|---|
| 默认数据位置 | `~/Documents/xwechat_files` 或 `~/xwechat_files` 等【需探查】；另有 Flatpak/Wine 等发行形态各自的沙箱路径【需探查】 | `%USERPROFILE%\Documents\xwechat_files`；用户可在微信设置中改到其他盘【需探查配置文件位置】 |
| 文件监听 | inotify（可能丢事件、跨挂载点不可靠） | ReadDirectoryChangesW（缓冲溢出会丢事件；mtime 延迟） |
| 文件锁 | 建议锁，读不受阻 | 需以 `FILE_SHARE_READ\|WRITE\|DELETE` 打开，否则可能干扰微信 |
| 权限 | POSIX 0600/0700 | NTFS ACL（仅当前用户）+ DPAPI |
| 分发 | 静态链接单文件（musl）或 AppImage | 单 exe（静态 CRT），可选签名 |

---

## 2. 总体架构

### 2.1 分层图

```mermaid
flowchart TD
  subgraph P["展示层 Presentation"]
    CLI["CLI（人读 + JSON/NDJSON）"]
    REST["REST API"]
    SSE["SSE 推送 /v1/events"]
    FUT["预留：Web UI / MCP"]
  end
  subgraph S["服务层 Service"]
    Q["查询服务"]
    SR["搜索服务"]
    EX["导出服务"]
    EV["事件总线 + 事件日志"]
    POL["隐私策略（隐藏规则）"]
  end
  subgraph D["领域层 Domain"]
    NM["归一化模型与存储 store.db"]
    IDX["自建全文索引"]
    MR["媒体解析链 MediaResolver"]
  end
  subgraph A["适配层 Adapter"]
    SA["Schema 适配器（探查 + 映射）"]
    SRC["SourceAdapter 注册表（聊天/联系人/会话/媒体；预留扩展）"]
  end
  subgraph E["引擎层 Engine"]
    DE["解密引擎（页 + WAL 回放）"]
    MIR["明文镜像 mirror/"]
    WT["增量监听 Watcher"]
  end
  subgraph F["基础层 Foundation"]
    AD["账号发现"]
    KS["密钥仓库 KeyStore"]
    KP["KeyProvider：导入（已实现）/ 自动（预留）"]
  end
  SRC_FILES[("xwechat_files/…/db_storage（只读）")]
  SRC_FILES --> AD
  SRC_FILES --> DE
  KP --> KS --> DE
  AD --> DE
  WT --> DE
  DE --> MIR --> SA --> SRC --> NM
  NM --> IDX
  NM --> MR
  NM --> Q & SR & EX
  WT --> EV
  POL --> Q & SR & EX & EV
  Q & SR & EX --> CLI & REST
  EV --> SSE
```

### 2.2 ASCII 数据流（全量与增量）

```
全量同步（首次 / 手动 resync）
  发现账号 ─► 选择源库 ─► 取指纹 ─► 读主库+WAL(内存/影子) ─► 再取指纹(不一致→重试)
     ─► HMAC 校验 + 解密每页 ─► WAL 链校验 + 回放到最后 commit ─► 写 mirror/<db>.plain.db
     ─► Schema 探查 ─► 映射读取 ─► 归一化 upsert 到 store.db ─► 建/补索引
     ─► 写 checkpoint ─► 事件日志记一条 sync.completed

增量（watch 循环）
  轮询 stat(+文件事件提示) ─► 指纹变化? ─否─► 休眠
                              │是
                              ▼
  读 WAL 新增帧 / 比对主库页 HMAC ─► 只解密变更页 ─► 打补丁到 mirror
     ─► 按 checkpoint 查新增行 + 近期窗口行哈希比对 ─► 归一化 upsert ─► 索引增量
     ─► 生成领域事件(去重) ─► 追加事件日志(分配 cursor) ─► 扇出到 SSE 订阅者队列
```

### 2.3 各层职责与可替换边界

| 层 | 职责 | 可替换边界（接口） | 典型替换 |
|---|---|---|---|
| 基础层 | 找账号、管密钥 | `AccountLocator`、`KeyProvider`、`KeyStore` | 新增自动取钥 Provider；换 Secret Service/DPAPI 后端 |
| 引擎层 | 一致快照、解密、WAL、增量页补丁 | `PageSource`（读字节）、`Decryptor`、`MirrorSink` | 镜像落盘 ↔ 纯内存；将来 SQLCipher 直连实现同一接口 |
| 适配层 | 源表→中间行 | `SourceAdapter`、`SchemaProfile` | 微信版本升级时只换 Profile；扩展朋友圈等只需新增 Adapter（本期不做） |
| 领域层 | 归一化实体、ID、媒体状态、索引 | `Store`、`SearchIndex`、`MediaResolver` 链 | FTS5 ↔ tantivy；媒体远程获取（预留、默认关闭） |
| 服务层 | 用例编排、隐私策略、事件 | `QueryService`、`EventBus` | — |
| 展示层 | CLI / REST / SSE | 只依赖服务层 DTO | 后续 Web UI、MCP 复用同一服务层 |

**关键边界原则**：展示层永远看不到原始微信表；领域层不知道 SQLCipher 存在；只有引擎层接触密钥材料。

---

## 3. 关键取舍

### 3.1 语言选型：Rust vs C++ vs Go

| 选项 | 优点 | 缺点 |
|---|---|---|
| **Rust** | 内存安全（解析不可信二进制格式时尤为重要）；`aes`/`cbc`/`hmac`/`pbkdf2`/`sha2` 纯 Rust 实现、无 OpenSSL 依赖；SQLite（含 FTS5、可选 SQLCipher）可内置编译；HTTP/SSE 生态成熟；Linux musl 与 Windows MSVC 均可产出单文件静态二进制；密钥可用 zeroize 类机制清零 | 学习曲线；编译慢；交叉编译 Windows 需 CI 原生构建更稳 |
| C++ | 可直接复用 WCDB/SQLCipher 原生实现；性能最好 | 内存安全风险最高；双平台构建（CMake + OpenSSL/依赖）与单文件分发成本高；HTTP/SSE 库生态零散 |
| Go | 交叉编译最简单；HTTP/SSE 标准库即可；开发快 | 用 SQLCipher 需 cgo，破坏"纯 Go 交叉编译"优势；纯 Go SQLite 实现性能与 FTS5 支持需评估；密钥内存清零难以保证（GC 复制） |

**推荐：Rust。**  
理由：本工具核心是"解析加密二进制 + 不可信输入（XML、媒体文件）"，内存安全收益最大；单文件分发在两个平台都可做到；自研解密引擎不需要 OpenSSL。  
代价：开发速度慢于 Go；需要在 CI 上分别原生构建 Linux 与 Windows 产物。

### 3.2 查询落地：明文物化 vs SQLCipher 直连 vs 混合

| 方案 | 描述 | 全量成本 | watch 增量成本 | 风险 |
|---|---|---|---|---|
| A. 明文物化 | 自研引擎把源库+WAL 解成明文 SQLite 镜像，再用普通 SQLite 查 | 一次整库解密（I/O + AES，GB 级库需数十秒级） | **低**：比对页 HMAC/读新 WAL 帧，只解密变更页并就地打补丁 | 明文落盘，需缓存保护 |
| B. SQLCipher 直连 | 把派生密钥交给 SQLCipher，内存按需解密 | 几乎为零 | **高或不安全**：直接打开源库会创建 `-shm`/加锁/可能 checkpoint，违反"不修改源数据"；`immutable` 模式则看不到 WAL。安全做法只能每次复制"主库+WAL"整套密文到影子目录再打开——每次轮询都是整库复制 | 无明文落盘；但每次查询都付解密开销，FTS 无法自建在其上 |
| C. 混合（推荐） | 自研引擎负责**一致快照 + WAL 回放 + 页级增量**，产出明文镜像（默认落私有缓存，可选纯内存）；镜像只作为适配层的读源；面向用户的查询全部走归一化 `store.db` + 自建索引 | 同 A | 同 A（低） | 同 A，但明文镜像可配置为"同步后即删 / 纯内存"，长期只保留归一化库 |

**推荐：C 混合。**  
理由：watch 是必备需求，页级增量只有在自研引擎掌握页与 WAL 时才廉价；B 在不碰源库的前提下增量成本是整库复制，且无法稳定看到 WAL 最新数据。同时保留 B 作为 `Decryptor` 的备选实现（用于交叉验证：同一快照两种方式结果应一致）。  
代价：要自研并严格测试 WAL 回放；明文存在于本地缓存，需第 6 节的保护措施。

### 3.3 展示形态组合与先后

| 形态 | 角色 | 阶段 |
|---|---|---|
| CLI（人读表格 + `--json`/NDJSON） | 首要交互、脚本化、验收工具 | P2 起 |
| REST（JSON） | 程序化访问，Web UI/MCP 的基础 | P4 |
| **SSE**（`/v1/events`） | **必备**：增量推送 | P4 |
| CLI `watch` | SSE 的终端形态（NDJSON 流），复用同一事件总线 | P4 |
| 本地 Web UI | 后置，仅预留：静态资源挂载点 + 同一 REST/SSE | 不在本期 |
| MCP | 后续可选：把查询/搜索封装为只读工具，复用服务层与隐藏规则 | 不在本期 |

**推荐**：CLI → REST+SSE → （后续）Web UI / MCP。理由：CLI 是最快的验证面；REST/SSE 是所有后续前端的唯一契约，先定契约再做 UI。  
为何选 SSE 而非 WebSocket：单向推送足够；基于 HTTP、天然支持 `Last-Event-ID` 断线续传；CLI 客户端用 curl 即可消费。代价：浏览器 `EventSource` 不能自定义请求头，影响鉴权方式（见 10）。

### 3.4 归一化模型 vs 暴露原始表

- **推荐：归一化模型对外，原始表只在调试模式可见。**
- 理由：微信 schema 会变，对外契约不能跟着变；跨分片合并、ID 统一、类型分类、媒体状态都必须在一个稳定模型里完成；隐藏规则只能在模型层统一执行。
- 代价：多一层映射与存储（`store.db` 体积约为源消息库的 0.5–1.5 倍，含索引）；新字段需要显式加入模型。缓解：每条消息保留 `raw` 扩展字段（原始类型码、未映射列的 JSON），保证不丢信息。
- 调试出口：`wxdt debug raw-query`（仅 CLI、默认关闭、不经 REST）。

### 3.5 微信 FTS vs 自建索引

| 选项 | 优点 | 缺点 |
|---|---|---|
| 复用微信 FTS | 已有数据 | 私有分词器不可用，无法 MATCH；结构未知【需探查】；覆盖范围不可控 |
| 自建 SQLite FTS5（trigram 分词） | 内置、单文件、无额外依赖；trigram 对中文子串检索可用 | 少于 3 个字符的查询无法走索引；索引体积较大 |
| 自建 tantivy + 中文分词 | 相关性排序好、体积可控 | 额外依赖与分词词典；单文件体积增大 |

**推荐：自建 SQLite FTS5 trigram**，1–2 字查询退化为在限定范围（会话/时间窗）内的 `LIKE` 扫描并提示用户。tantivy 作为后续可替换实现（`SearchIndex` 接口）。  
代价：索引体积；短词检索慢。

### 3.6 增量轮询与 checkpoint

- **触发**：以**定时轮询 stat 为准**，文件系统事件（inotify / ReadDirectoryChangesW）只作为"提前唤醒"提示。理由：两平台事件机制都会丢事件，Windows 还有 mtime 延迟。
- **轮询间隔**：默认 1s；自适应——检测到变化后 500ms 连续轮询 10 次，空闲 60s 后退到 3s，最大 5s；可配置。
- **变更检测分级**（由廉价到昂贵）：
  1. stat 指纹（大小/mtime）+ 读 WAL 头 32 字节（salt、checkpoint 序号）；
  2. WAL 同一代内：只读上次偏移之后的新帧；
  3. WAL 换代（salt 变）或主库大小/指纹变：读主库全部页尾 HMAC（每页 64 字节，顺序 I/O）与上次比对，只解密变更页。
- **checkpoint（本工具自身的进度点，非 SQLite checkpoint）**，按源库持久化：
  - 源库指纹、WAL 代（salt + checkpoint 序号）、已处理 WAL 偏移、页 HMAC 摘要表；
  - 按源表：最大本地自增 id / 最大排序序号【需探查列名】；
  - 近期窗口行哈希（默认每会话最近 200 行或 72 小时），用于发现撤回、编辑等"原地修改"。
- **对账**：每小时（可配）或手动触发一次全量对账，修复增量遗漏；对账产生的差异同样发事件。
- 代价：近期窗口外的原地修改只会在对账时被发现（延迟上限 = 对账周期）。

---

## 4. 模块设计

以下伪签名仅表达输入输出与语义，不是实现代码。错误统一为分层错误类型，每层只向上暴露本层语义的错误。

### 4.1 账号发现 `discovery`

- **职责**：在两平台定位 `xwechat_files` 根目录与账号目录，列出可处理的源库。
- **输入**：配置中的显式路径（优先）、平台默认候选路径列表、环境变量覆盖。
- **输出**：`Account { account_id, root_path, db_files[], media_roots[], platform }`。
- **策略**：
  - 识别账号目录的唯一判据是"其下存在 `db_storage/` 且含已知子目录（message/contact/session）"，不依赖目录命名模式（社区观测为 `wxid_xxx_后缀` 形态【需探查】）。
  - Windows：默认 Documents 路径 + 扫描微信配置文件中记录的自定义路径【需探查配置位置与格式】；找不到则要求用户 `--root` 指定。
  - Linux：多个候选（home 下 Documents、home 根、Flatpak/Wine 前缀【需探查】）；同样支持 `--root`。
- **伪签名**：
  - `discover(opts) -> Result<Vec<Account>, DiscoveryError>`
  - `list_sources(account) -> Vec<SourceDb { kind, path, has_wal }>`
- **错误**：`RootNotFound`（给出已尝试路径列表）、`PermissionDenied`、`NoAccount`。

### 4.2 密钥导入与存储 `keystore`

- **职责**：导入用户提供的密钥，判别形态，按首页 HMAC 验证，安全存储；对引擎提供"按 salt 取派生密钥"。
- **导入来源**：命令行交互输入（不回显）、标准输入、文件（JSON/文本，兼容常见工具的"salt→key"或"库路径→key"导出格式，具体格式按样本适配【需探查】）。禁止把密钥作为命令行参数明文传入（会进 shell 历史与进程列表）。
- **形态判别**：对每个候选源库，分别按 passphrase 型与 raw 型派生，验首页 HMAC；记录匹配结果。
- **存储内容**（每条）：`{ key_id, form: passphrase|raw, salt_hex 列表(匹配的库), derived_enc_key, mac_key 可再派生故不存, created_at, source: imported }`。passphrase 型同时缓存派生后的 enc_key，原始口令默认不保存（可选保存）。
- **存储后端**：
  - Linux：`$XDG_CONFIG_HOME/wxdt/keys.json`，文件 0600、目录 0700；启动时检查权限，过宽则拒绝使用并提示。可选 Secret Service（libsecret）后端。
  - Windows：`%APPDATA%\wxdt\keys.bin`，内容用 DPAPI（当前用户作用域）加密，文件 ACL 仅当前用户。
- **KeyProvider 预留**：`KeyProvider { name, acquire(account) -> Result<Vec<KeyMaterial>> }`。本期仅实现 `ImportProvider`；`AutoProvider` 只占位注册点，不实现、不设计其内部。媒体图片密钥使用同一仓库、独立 `kind=media_image`。
- **伪签名**：
  - `import(material, account) -> Result<ImportReport { matched_dbs, unmatched_dbs, form }, KeyError>`
  - `resolve(salt) -> Result<DerivedKey, KeyError>`（DerivedKey 在内存中使用后清零）
  - `verify_all(account) -> VerifyReport`
  - `remove(key_id)`、`list()`（只显示 key_id、形态、匹配库数，不显示密钥）
- **错误**：`NoMatch`（任何库都验不过）、`AmbiguousForm`（理论上不应发生，记录告警）、`InsecurePermissions`、`StoreCorrupted`。

### 4.3 解密引擎 `engine`

- **职责**：一致快照、页解密、WAL 回放、页级增量打补丁、产出明文镜像。
- **子组件**：
  - `SnapshotReader`：指纹—读取—指纹核对—重试。
  - `PageCodec`：HMAC 验证 + AES-256-CBC 解密 + 首页头还原 + reserve 清零。
  - `WalReplayer`：解析 WAL 头/帧头、校验和链、确定最后 commit 帧、生成页号→最新帧映射。
  - `MirrorWriter`：写/补丁 `mirror/<account>/<db>.plain.db`；最后修正 SQLite 头中的页数为 commit 帧声明的数据库页数（截断多余页）。
- **伪签名**：
  - `snapshot(source, key) -> Result<Snapshot { pages_changed, db_pages, wal_gen, fingerprint }, EngineError>`
  - `materialize_full(source, key, sink) -> Result<MirrorInfo, EngineError>`
  - `apply_incremental(source, key, prev_checkpoint, sink) -> Result<Delta { changed_pages, new_checkpoint }, EngineError>`
  - `verify_mirror(mirror, exclude_fts=true) -> IntegrityReport`
- **处理顺序**：读字节 → 校验和链（WAL，密文上做）→ 逐页 HMAC → 解密 → 合并（WAL 覆盖主库页）→ 写镜像 → 原子替换（写临时文件后 rename；增量补丁写在镜像副本上或在镜像上使用 SQLite 事务外的页写入 + 完成后校验，二者择一在实现期评估）。
- **错误**：
  - `HmacMismatch { page }`：首次出现视为并发撕裂 → 重试；重试耗尽仍失败 → 判定密钥错误或文件损坏，报告到 `/health`。
  - `SnapshotUnstable`：重试耗尽，本轮跳过，下轮再试，不发事件。
  - `WalCorrupt`：截到最后有效 commit 帧并告警，不报致命错。
  - `UnsupportedFormat`：页大小/参数不符，致命，指向兼容性降级流程。

### 4.4 Schema 适配 `adapter`

- **职责**：在明文镜像上探查表结构，按 `SchemaProfile` 把源表映射为中间行 `RawMessage / RawContact / RawSession / RawChatroom / RawMediaRef`。
- **SchemaProfile（声明式）**：每个逻辑字段给出候选列名列表、类型、是否必需、变换（如解压、前缀拆分）；每个逻辑表给出表名匹配规则（如 `Msg_` 前缀 + 32 位十六进制【需探查】）。
- **探查流程**：读 `sqlite_master` → 匹配表 → `PRAGMA table_info` → 按候选列名绑定 → 计算 schema 指纹（表名模式 + 列名/类型排序后哈希）→ 与已知指纹库比对 → 产出 `ProbeReport`。
- **会话→分片路由**：扫描每个分片的 `sqlite_master`，建立 `会话表名 → [分片]` 索引；通过 md5(username) 反查会话（username 列表来自联系人与会话库）。无法反查的表标记为"孤儿会话"，仍导入、显示为未知会话。
- **伪签名**：
  - `probe(mirror_set) -> ProbeReport { profile_match, missing_required, unknown_columns, fingerprint }`
  - `read_messages(conv, shard, since_checkpoint, window) -> Iterator<RawMessage>`
  - `read_contacts() / read_sessions() / read_chatrooms() / read_media_refs()`
- **错误**：缺必需列 → 该适配器进入 `degraded`，停止写入对应实体但不影响其他实体；未知列 → 进入 `raw` 扩展字段并在报告中列出。

### 4.5 领域模型 `domain`

- **职责**：把中间行归一化为第 5 节实体；生成稳定 ID；跨分片合并、排序、去重；内容解析（文本、XML 应用消息、系统消息）；维护 `store.db`。
- **内容解析**：
  - 内容列可能压缩 → 由 Profile 声明的变换解压【需探查算法】；
  - 群消息发送者：Profile 声明来源（独立列/映射表/内容前缀）【需探查】；
  - 类型 49 等 XML：用安全 XML 解析器（禁用外部实体、限制深度与大小），抽取标题、描述、URL、文件名、引用消息 id 等；解析失败保留原文。
- **伪签名**：
  - `normalize(raw) -> Result<Message, ParseIssue>`（ParseIssue 不致命，记录在消息的 `parse_status`）
  - `upsert_batch(messages) -> UpsertResult { inserted, updated(revision++), unchanged }`
  - `merge_order(conversation) -> 有序游标`
- **错误**：单条消息解析失败不得中断批次，降级为 `Unknown` 并保留 raw。

### 4.6 媒体解码 `media`

- **职责**：根据消息中的媒体引用解析本地文件、判定状态、按需解码与转码、生成缩略图缓存。
- **MediaResolver 链**（按顺序尝试）：
  1. `MappingDbResolver`：查媒体映射库得相对路径【需探查】；
  2. `ConventionResolver`：按目录约定推导（会话哈希/年月/类型）【需探查】；
  3. `EmbeddedBlobResolver`：语音等存于库内 blob【需探查】；
  4. `RemoteFetcher`：**预留扩展点，默认关闭，本期不实现**（不设计任何 CDN 拉取）。
- **解码器**：`DatImageDecoder`（旧 XOR 格式自动探测；新版本格式需媒体密钥，无钥 → `locked`）、`SilkDecoder`（→ WAV/OGG）、视频/文件直通。解码结果按内容哈希缓存于 `cache/media/`。
- **媒体状态**（必须显式返回）：`available`（原件可用）、`thumb_only`（只有缩略图，高清/原图本地缺失）、`missing`（本地无任何文件）、`locked`（文件在但缺解码密钥）、`unsupported`（未知格式）、`error`（解码失败，附原因）。
- **伪签名**：
  - `resolve(media_ref) -> MediaInfo { state, variants[{kind: thumb|normal|hd|original, path?, mime?, size?}] }`
  - `open(media_id, variant, transcode?) -> Result<ByteStream, MediaError>`
- **错误**：解码异常不得影响消息本身展示；文件出现（用户后来在微信里点开下载）时由 watcher 触发 `media.updated` 事件。

### 4.7 索引搜索 `search`

- **职责**：对归一化消息（文本、XML 抽取的标题/描述/文件名）、联系人名/备注/群名建立全文索引；提供带过滤的搜索。
- **实现**：`store.db` 内 FTS5（trigram）外部内容表；增量随 upsert 同步；隐藏会话的数据**不进索引**（规则变更时重建相关部分）。
- **查询能力**：关键词、会话过滤、发送者过滤、时间范围、类型过滤、分页（基于游标）；结果带高亮片段与上下文定位（会话 id + 消息 id）。
- **伪签名**：`search(query, filters, cursor, limit) -> SearchPage { hits[], next_cursor, mode: index|scan }`
- **错误**：查询语法错误返回 400 级错误并提示；短词进入 scan 模式并限制扫描范围。

### 4.8 增量监听 `watcher`

- **职责**：轮询/事件驱动变更检测，驱动引擎增量、适配层增量读取、领域 upsert，最后产出领域事件。
- **流水线**：`Detect → Snapshot/Delta → Adapter.read(since) → Domain.upsert → Diff → EventLog.append → Bus.fanout`，单写者顺序执行，避免并发写 `store.db`。
- **延迟预算**（从微信把数据写入本地文件起算，P95 目标 ≤ 2s）：

| 阶段 | 预算 |
|---|---|
| 检测（轮询间隔 1s，平均 0.5s） | ≤ 1000ms |
| 快照 + 增量解密（通常几页到几十页） | ≤ 300ms |
| 适配读取 + 归一化 + 索引 | ≤ 300ms |
| 事件落日志 + 推送 | ≤ 100ms |
| 余量（重试一次） | ≤ 300ms |

  注：微信自身何时把消息写入本地文件不在可控范围内，不计入预算。
- **伪签名**：`run(account, config, bus) -> 长期任务`；`tick() -> TickReport { changed_sources, events_emitted, duration }`
- **错误**：单源失败隔离（其他源继续）；连续失败指数退避并在 `/health` 与事件流中发 `source.degraded`。

### 4.9 事件与 SSE 推送 `events`

- **事件日志**：`store.db` 内 `event_log(cursor 自增, ts, type, key, payload_json)`。`cursor` 单调递增，是对外的唯一续传依据。保留策略：默认保留 7 天或 100 万条（取先到者）。
- **事件类型**：`message.new`、`message.updated`（撤回、编辑、媒体状态变化导致的修订）、`session.updated`、`contact.updated`、`chatroom.updated`、`media.updated`、`sync.completed`、`sync.reset`、`source.degraded`、`stream.lag`。
- **SSE 帧格式**：
  - `id:` = cursor；`event:` = 事件类型；`data:` = 单行 JSON；心跳为注释行（每 15s）。
  - data 字段：`{ "v":1, "cursor":…, "type":…, "account":…, "conversation":…, "key":"msg_uid#revision", "ts":…, "payload":{ 归一化 DTO，已应用隐藏规则 } }`。
  - 也提供 `?payload=ref` 模式，只推 id，客户端按需 REST 拉取（降低带宽）。
- **断线续传**：客户端带 `Last-Event-ID`（或 `?after=cursor`）重连，服务端从事件日志回放 `> cursor` 的事件，再切到实时；cursor 早于保留下限 → 先发 `sync.reset`（附当前 cursor），客户端应通过 REST 全量重取后从新 cursor 继续。
- **去重**：投递语义为"至少一次"；每个事件带幂等键 `key`（实体 id + revision），客户端按 key 去重；服务端在同一 tick 内对同一实体合并为一条（取最新 revision）。
- **背压与慢消费者**：
  - 每个订阅者有界队列（默认 1024 条 / 4MB）；
  - 队列满时不阻塞总线：丢弃该订阅者队列，推送一条 `stream.lag { resume_from: 最后成功投递 cursor }` 后关闭连接，客户端用该 cursor 重连走日志回放；
  - 回放阶段按批读取日志（默认 500 条/批），受 TCP 写缓冲驱动，不预加载；
  - 订阅者上限（默认 16），超出返回 503。
- **过滤**：`?conversation=…&types=…`；过滤在服务端执行，cursor 仍为全局 cursor（跳过的事件不影响续传）。
- **伪签名**：`subscribe(filter, after_cursor) -> EventStream`；`append(events) -> Vec<cursor>`。

### 4.10 展示层 `presentation`

- **CLI 命令（草案）**：
  - `wxdt doctor`（环境、路径、权限、密钥匹配、探查报告）
  - `wxdt accounts`、`wxdt key import|list|verify|remove`
  - `wxdt sync [--full]`、`wxdt sessions`、`wxdt contacts`、`wxdt show <conv> [--before/--after/--limit]`
  - `wxdt search <q> [filters]`、`wxdt media get <id> [--variant]`、`wxdt export …`
  - `wxdt watch [--json]`（NDJSON 事件流，与 SSE 同源）、`wxdt serve`（REST + SSE）
  - 所有列表命令支持 `--json`；退出码分级（0 成功 / 2 用法 / 3 密钥 / 4 源不可读 / 5 降级）。
- **REST（`/v1`，只读 GET 为主）**：
  - `GET /health`、`GET /schema/report`
  - `GET /accounts`、`GET /contacts`、`GET /chatrooms/{id}/members`
  - `GET /conversations`（按最后活跃排序、游标分页）
  - `GET /conversations/{id}/messages?before=&after=&around=&limit=`
  - `GET /messages/{uid}`、`GET /media/{id}?variant=&transcode=`（支持 Range）
  - `GET /search?q=&…`
  - `POST /exports`（创建导出任务）、`GET /exports/{id}`（状态与下载）
  - `GET /events`（SSE）
  - 统一错误体：`{ error: { code, message, hint } }`，不包含任何消息内容。
- **Web UI 预留**：`serve` 支持挂载静态目录到 `/ui/`（默认关闭）；不设计页面。

### 4.11 导出 `export`

- **职责**：按会话/时间范围/类型导出为可长期保存的格式。
- **格式**：NDJSON（无损，含 raw 扩展，推荐作为备份格式）、HTML（单会话自包含，可离线浏览）、Markdown、CSV（扁平）。
- **媒体**：可选复制已存在的媒体文件到导出目录（解码后格式）；缺失/锁定媒体以占位符 + 状态说明标注。
- **伪签名**：`export(spec { scope, format, include_media, redact }) -> JobId`；`job_status(id) -> { progress, output_path, warnings }`
- **安全**：导出前打印/返回风险提示（明文、含第三方隐私）；隐藏规则强制生效；输出目录默认 0700；可选导出加密包（见 10）。

---

## 5. 数据模型

### 5.1 实体

| 实体 | 关键字段 | 说明 |
|---|---|---|
| Account | `account_id`(账号目录名)、`self_username`、`root_path`、`platform`、`schema_fingerprint`、`status` | 一个工具实例可管理多个账号，数据隔离 |
| Contact | `username`、`alias`、`remark`、`nickname`、`display_name`(派生：备注>昵称>username)、`kind`(person/chatroom/official/other)、`avatar_ref`、`raw` | 公众号类 username 只作为联系人存在，不处理其内容 |
| Chatroom | `username`(@chatroom 后缀【需探查】)、`name`、`owner`、`members[{username, group_nickname}]` | 群成员来源【需探查】 |
| Conversation | `conv_id`(=对方或群 username)、`kind`(direct/group/system)、`last_msg_uid`、`last_activity`、`unread`(源数据有则带)、`hidden`(策略派生) | 来源会话库 + 消息表反推 |
| Message | `msg_uid`、`conv_id`、`sender`、`is_self`、`ts`、`sort_key`、`type`、`subtype`、`content`(归一化结构体)、`media_ids[]`、`quote_uid?`、`status`(normal/revoked/…)、`revision`、`parse_status`、`source{shard, table, local_id, server_id?}`、`raw{type_code, unmapped_columns}` | 核心实体 |
| Media | `media_id`、`msg_uid`、`kind`(image/voice/video/file/emoji)、`variants[]`、`state`、`md5?`、`size?`、`duration?`、`file_name?` | 状态显式建模 |
| SyncState | 每源库 checkpoint、指纹、WAL 代、页 HMAC 摘要 | 内部 |
| EventLog | 见 4.9 | 内部 + 对外续传 |

### 5.2 消息类型分类（归一化）

| 归一化类型 | 源类型码（社区常见，需探查确认） | 内容结构 |
|---|---|---|
| `text` | 1 | 文本 |
| `image` | 3 | media_id |
| `voice` | 34 | media_id、时长 |
| `contact_card` | 42 | 名片 username/昵称 |
| `video` | 43 | media_id、时长 |
| `emoji` | 47 | 表情 md5/本地路径（远程表情不拉取，可能 `missing`） |
| `location` | 48 | 坐标、标签 |
| `app.link` / `app.file` / `app.miniprogram` / `app.quote` / `app.transfer` / `app.redpacket` / `app.music` / `app.chat_history` / `app.other` | 49 + XML 子类型 | 标题、描述、URL、文件名、引用 uid 等 |
| `call` | 50 | 时长/状态（若可得） |
| `system` | 10000 | 系统文本 |
| `revoke` / `system.other` | 10002 等 | 撤回提示等 |
| `unknown` | 其他 | 保留原始类型码与内容 |

转账、红包只做展示性描述，不解析金额以外的任何交易语义。

### 5.3 ID 体系

- `account_id`：账号目录名（本地唯一）。
- `conv_id`：会话 username（微信内稳定标识）。
- `msg_uid`：
  - 首选：`hash(account_id, conv_id, server_id)`，若源表存在全局服务器消息 id 且非 0【需探查列】；
  - 兜底：`hash(account_id, conv_id, shard_id, local_id, create_time)`。
  - 采用稳定哈希（如 128 位截断），写入时记录来源，以便在两种方式间迁移。
- `media_id`：`hash(msg_uid, kind, ordinal)`；媒体文件内容哈希单独存储，用于缓存去重。
- 对外 API 只暴露 `msg_uid`/`media_id`/`conv_id`，不暴露 local_id 等内部细节（调试模式除外）。

### 5.4 跨分片合并、排序、去重

- **排序键** `sort_key = (ts, source_sort_seq?, shard_order, local_id)`。若源表有专用排序列【需探查】优先使用；`ts` 秒级精度不够时由后续键兜底，保证全序稳定。
- **合并**：时间线查询对该会话涉及的分片做 k 路归并（各分片按排序键有序读取），游标分页基于 `sort_key` 编码，不用 offset。归一化后 `store.db` 已全局有序，k 路归并只在同步阶段发生。
- **去重**：同一 `server_id` 在多个分片出现（分片迁移/重复写入时可能发生【需探查是否存在】）→ 保留"最新修订"的一条，其他记为别名来源；无 server_id 时按 (conv, sender, ts, 内容哈希) 做疑似重复检测，只告警不合并。
- **修订**：同一 `msg_uid` 内容哈希变化 → `revision+1`，产生 `message.updated` 事件；撤回体现为 `status=revoked` 并保留撤回前已同步的内容（本人备份语义），展示时可选隐藏。

---

## 6. 安全与隐私

### 6.1 威胁模型

- 保护对象：数据库密钥、明文缓存、归一化库、导出文件、本地服务接口。
- 主要威胁：同机其他用户/进程读取缓存；浏览器中恶意网页访问本地服务（CSRF、DNS rebinding）；日志、崩溃转储、云同步盘、系统索引泄露；导出文件外流。
- 不防御：已获得 Hong 本人账户权限或管理员权限的攻击者（与微信自身同等暴露面）。

### 6.2 密钥存储

- Linux：0600 文件、0700 目录，启动校验权限与属主；可选 Secret Service。Windows：DPAPI 用户作用域 + 仅当前用户 ACL。
- 内存：派生密钥在使用后清零；禁止进入日志、错误消息、崩溃报告；进程禁用 core dump（Linux 设置不可转储；Windows 关闭本工具的错误报告转储）。
- 导入入口不接受命令行参数形式的密钥。

### 6.3 明文缓存保护

- 位置：Linux `$XDG_CACHE_HOME/wxdt/`，Windows `%LOCALAPPDATA%\wxdt\`（非漫游、不在 Documents/云同步目录）；目录 0700 / 仅当前用户 ACL。
- 镜像策略（可配）：`persist`（默认，增量最省）、`ephemeral`（同步完即删，watch 时每次换代需重建）、`memory`（纯内存，适合小库）。
- `store.db` 可选"加密存储模式"：用工具自有随机密钥（存于 KeyStore）以 SQLCipher 加密归一化库。是否默认开启见 10。
- 在缓存目录放置排除标记，提示 Linux 桌面索引器与 Windows Search 不索引（Windows 设置"不索引内容"属性）；文档提示用户把该目录排除出备份/同步软件。
- `wxdt purge`：安全删除镜像、缓存、索引（尽力覆盖 + 删除，SSD 上提示无法保证物理擦除，推荐全盘加密）。

### 6.4 本地服务绑定与鉴权

- 只绑定 `127.0.0.1`（与 `::1`），不提供绑定 0.0.0.0 的选项（需要远程访问应使用用户自己的 SSH 隧道）。
- 鉴权：首次 `serve` 生成随机 token，写入 0600 文件；请求需带 `Authorization: Bearer`。（浏览器 SSE 的鉴权方式待定，见 10。）
- 防 DNS rebinding：校验 `Host` 头必须为 `127.0.0.1:端口`/`localhost:端口`。
- 防 CSRF：默认不发 CORS 头；拒绝带非本工具 `Origin` 的请求；所有状态变更接口（导出任务）要求 POST + token。
- 媒体接口设置 `Content-Disposition` 与严格 `Content-Type`、`X-Content-Type-Options: nosniff`，防止被当作网页执行。

### 6.5 隐藏规则

- 配置：按会话、联系人、群、关键字（可选）定义隐藏；作用于**所有出口**：CLI、REST、SSE、搜索、导出、MCP（未来）。
- 执行点：服务层统一过滤（领域层存数据，服务层决定可见性），搜索索引不收录被隐藏会话的内容。
- 规则修改需本地 CLI 操作（不提供 REST 修改接口）。

### 6.6 日志脱敏

- 默认日志只含：模块、事件类型、计数、耗时、页号、错误码；username 以短哈希表示；从不记录消息内容、联系人名、密钥、文件完整路径中的账号目录名（替换为 `<acct>`）。
- `--debug` 仍遵守以上规则，只增加结构信息（表名哈希、列名），密钥永不出现。
- `doctor` 报告可安全分享给他人排障：自动脱敏。

### 6.7 导出风险

- 导出即产生不受本工具保护的明文副本，且包含第三方（聊天对象）隐私；每次导出提示并记录（本地审计日志，仅记录时间、范围、格式、条数）。
- 可选：导出为加密压缩包（口令由用户输入）；导出时可应用脱敏规则（替换他人昵称为代号、去除媒体）。

---

## 7. 兼容与演进

### 7.1 微信版本变化时各层的脆弱性

| 层 | 可能变化 | 可能性 | 检测 | 降级 |
|---|---|---|---|---|
| 路径发现 | 默认目录、配置位置变化 | 中 | 找不到 db_storage | 要求 `--root`，`doctor` 指导 |
| 加密参数 | KDF 轮数、页大小、HMAC 算法变化 | 低 | 已验证过的密钥突然全部 HMAC 失败 | 停止同步、保留旧数据、报告 `UnsupportedFormat`；参数做成可配置的 cipher profile |
| 密钥轮换 | 重装/重新登录导致密钥或 salt 变 | 中 | 新 salt 无匹配密钥 | 提示重新导入 |
| WAL 行为 | 换用其他日志模式 | 低 | 无 `-wal` 或 magic 不符 | 仅读主库并标注"可能非最新" |
| 表结构 | 表名、列名、分片规则变化 | **高** | schema 指纹不在已知库 / 必需列缺失 | 按候选列名尽力绑定；必需列缺失的实体进入 degraded |
| 内容编码 | 压缩算法、XML 结构、类型码变化 | 中高 | 解压失败率、`unknown` 比例突增 | 保留 raw，展示为 unknown |
| 媒体格式 | `.dat` 新版本头、路径规则 | **高** | 识别不到头/路径不存在比例突增 | `unsupported`/`missing`，不影响消息 |
| FTS | 分词器变化 | 不相关 | — | 不依赖 |

### 7.2 运行时探查 vs 写死

- **推荐：声明式 Profile + 运行时探查 + 指纹锁定**。
  - Profile 声明逻辑字段的候选列名、类型与变换，不写死单一列名；
  - 运行时探查绑定实际列，并计算 schema 指纹；
  - 已在真实环境验证过的指纹进入"已知库"（只记录结构，不含数据），命中时以"完全支持"运行；未命中但必需列齐全时以"兼容模式"运行并在 `/health` 提示；必需列缺失则降级。
- 理由：纯写死遇版本升级即全坏；纯启发式可能"静默地错"（绑错列）。指纹锁定让"已验证"和"猜测"在运行时可区分。
- 健康度指标：每次同步统计 unknown 类型比例、解析失败率、媒体 missing/unsupported 比例，与上次对比，突变时告警。

### 7.3 探查方法（用于所有【需探查】项）

1. 在 Hong 本机用 `wxdt doctor --probe` 生成**仅含结构不含数据**的报告：表名（`Msg_` 类表名替换为模式）、列名、类型、索引、行数量级、类型码分布直方图、内容列前若干字节的格式特征（是否为压缩魔数、是否为 XML 开头）——不输出任何实际内容。
2. 对内容格式：统计 magic 字节分布判断压缩算法；对 XML 子类型：统计标签路径出现频次。
3. 对分片规则：统计每个分片的时间范围与会话分布。
4. 对媒体：统计媒体目录结构模式与 `.dat` 文件头前 8 字节分布、映射库表结构。
5. 对路径发现：两平台各记录实际根目录位置与微信安装形态。
6. 探查结果写入 Profile 与已知指纹库后，相应【需探查】标记才可移除。

### 7.4 扩展点（仅预留，不设计）

- `SourceAdapter` 注册表：未来朋友圈、收藏、公众号如需支持，以新 Adapter + 新领域实体加入，不改动引擎与现有实体。
- `KeyProvider`：自动取钥。
- `MediaResolver::RemoteFetcher`：默认关闭的远程获取扩展点，本期不实现。
- 展示层：Web UI 静态挂载、MCP 适配器。

---

## 8. 测试策略

**原则：测试与 CI 全程不使用任何真实个人数据**；真实数据只在 Hong 本机由他本人运行验收命令，且产出只含统计与结构。

### 8.1 合成 SQLCipher 夹具

- **夹具生成器**（测试工具，非产品功能）：用标准 SQLCipher（cipher_compatibility=4）以已知口令创建数据库，写入**虚构**的、结构模仿第 1.6 节（按探查结果更新）的表与行：虚构联系人、群、会话、各类型消息（含 XML 应用消息、压缩内容、群消息发送者编码）。
- 夹具变体：
  - passphrase 型与 raw 型两种密钥；多库不同 salt；
  - WAL 场景：未 checkpoint 的多次提交、尾部未提交事务、尾部撕裂帧、校验和断裂、WAL 重置后残留旧代帧、大端/小端 magic；
  - 页大小异常、HMAC 篡改单字节、截断文件；
  - 带私有分词器名的 FTS 表（模拟"整库检查报错、普通表可读"）。
  - 媒体夹具：虚构图片按旧 XOR 格式生成；SILK 样本使用公开测试向量或自行编码的合成音频；新版本 `.dat` 仅做"识别为 locked"的测试。
- **参考答案**：同一夹具用 SQLCipher 官方 `sqlcipher_export` 导出明文作为基准。

### 8.2 单元测试

- PageCodec：首页/普通页解密、头还原、reserve 清零；HMAC 输入（页号小端）正确性；篡改检测。
- KDF：与 SQLCipher 行为对拍（相同口令+salt 得到可打开的库）；passphrase/raw 自动判别。
- WalReplayer：最后 commit 判定、同页多帧取最新、salt 不符帧丢弃、校验和链断裂处截断、数据库页数截断。
- Adapter：各种列名候选绑定、缺列降级、未知列进入 raw。
- Domain：类型分类表、XML 解析（含恶意 XML：实体扩展、超深嵌套、超大）、ID 稳定性、跨分片归并与去重、修订号。
- 事件：cursor 单调、去重键、续传边界、日志过期 → `sync.reset`。
- 模糊测试：页解析、WAL 解析、XML、`.dat` 头识别、SILK 解码入口。

### 8.3 并发写入一致性测试

- 写者进程：用 SQLCipher 对夹具库以 WAL 模式持续写入（每事务插入若干行并更新一个单调计数行），周期性执行 checkpoint（PASSIVE/RESTART/TRUNCATE 混合），模拟微信行为。
- 读者：本工具的快照/增量循环高频运行。
- 断言：每个快照满足 SQLite `integrity_check`（FTS 表除外）；计数行与行数一致（证明是某个已提交状态，无撕裂）；快照计数单调不减；增量结果与同一时刻全量结果一致；最终事件流覆盖所有插入且无重复 key。
- Windows 专项：验证本工具打开源文件期间写者可正常写入、重命名、删除 WAL（共享模式正确）；验证 mtime 延迟时仍能靠大小/WAL 头检测变化。
- Linux 专项：inotify 丢事件（大量快速写入）时依靠轮询仍能收敛。

### 8.4 端到端与性能

- 合成大库（例如 200 万条消息、1GB 级）测：全量同步耗时、内存峰值、增量单 tick 耗时、SSE 延迟分布（P50/P95/P99）、慢消费者触发 `stream.lag` 与续传正确性。
- 交叉验证：引擎物化结果 vs SQLCipher 直连读取（同一快照）逐表比对。

### 8.5 验收门（贯穿各阶段）

- 门 A（正确性）：全部夹具与官方导出逐字节/逐行一致。
- 门 B（一致性）：并发写入测试连续运行 30 分钟零撕裂、零丢失。
- 门 C（真实环境，Hong 本机）：`doctor` 全绿或明确列出降级项；非 FTS 库镜像 `integrity_check` 通过；探查报告人工确认；Hong 抽查若干会话与微信客户端显示一致。
- 门 D（安全）：权限检查、日志扫描（自动 grep 测试数据中的已知虚构内容与测试密钥，必须零命中）、服务仅回环可达、Host/Origin 校验测试通过。
- 门 E（双平台）：Linux 与 Windows CI 上全部自动化测试通过，产物为单文件可执行。

---

## 9. 分阶段路线

| 阶段 | 范围 | 交付物 | 验收标准 | 明确不做 |
|---|---|---|---|---|
| **P0 探查与夹具** | 夹具生成器；`doctor --probe` 结构探查；路径发现（两平台） | 夹具集、探查报告格式、初版 SchemaProfile | 夹具可被 SQLCipher 官方工具打开；Hong 本机产出结构报告并据此更新【需探查】项 | 不解析消息语义 |
| **P1 密钥与解密引擎** | 密钥导入/判别/存储/验证；页解密；WAL 回放；一致快照；明文镜像；CLI `key *`、`sync --mirror-only` | 引擎 + 单元/模糊/并发测试 | 门 A、门 B；Hong 本机全部目标库 HMAC 验证通过、镜像 integrity 通过（FTS 豁免） | 不做 schema 映射 |
| **P2 适配与领域模型** | Schema 适配；归一化 store；联系人/群/会话/消息；跨分片合并去重；CLI `sessions/contacts/show` | store.db 模式、类型分类、CLI | 门 C；unknown 类型比例低于阈值（建议 <1%）；抽查一致 | 不做媒体解码、不做搜索 |
| **P3 搜索与导出** | FTS5 trigram 索引；短词 scan；NDJSON/HTML/Markdown/CSV 导出；隐藏规则 | `search`、`export` | 搜索召回在合成集上 100%（子串语义）；导出可离线打开；隐藏规则在所有出口生效（自动化测试） | 不做语义/向量检索 |
| **P4 增量与 REST/SSE** | watcher（轮询+事件提示）；页级增量；事件日志；REST；SSE（续传、去重、背压）；CLI `watch`、`serve`；鉴权 | API 规范文档、事件格式规范 | 延迟 P95 ≤ 2s（合成写者）；断线续传零丢失；慢消费者不影响其他订阅者；门 D | 不做 Web UI |
| **P5 媒体** | MediaResolver 链；旧 `.dat`、SILK 转码、视频/文件直通；媒体状态；媒体密钥导入接口；`media.updated` 事件 | `/media` 接口、`media get` | 状态分布报告与实际文件一致；缺失/锁定均显式标注；解码失败不影响消息 | 不联网补媒体；不做 CDN |
| **P6 打包与加固** | 两平台单文件产物、签名（可选）、升级说明、性能调优、`purge` | 发布包、用户手册 | 门 E；干净机器上从下载到首次同步 ≤ 10 分钟 | — |
| 后续（不在本期） | Web UI、MCP、自动取钥、朋友圈/收藏/公众号、远程媒体扩展 | — | 各自另立设计 | — |

注：P4 依赖 P2（事件载荷是归一化 DTO），可与 P3 并行开发。

---

## 10. 风险与未决问题

### 10.1 主要风险

| 风险 | 影响 | 缓解 |
|---|---|---|
| 微信升级改表结构/内容编码 | 适配层失效 | Profile + 指纹 + 降级；`doctor` 快速产出结构报告 |
| 新版 `.dat` 需独立图片密钥 | 图片大量 `locked` | 媒体密钥导入接口；显式状态；不影响其他功能 |
| Windows mtime 延迟、事件丢失 | 增量延迟或漏检 | 指纹含大小与 WAL 头；定时对账 |
| 读取干扰微信（锁/共享模式） | 微信异常 | 只用共享读模式打开源文件，绝不以 SQLite 打开源库；Windows 专项测试 |
| 大库全量同步慢 | 首次体验差 | 进度显示、可中断续跑（按分片 checkpoint）、按最近时间优先 |
| 明文缓存泄露 | 隐私 | 第 6.3 节措施 + 可选加密存储 + 推荐全盘加密 |
| 社区信息不准确 | 设计偏差 | 所有【需探查】项在 P0 用真实结构报告核实 |

### 10.2 未决问题（均附推荐默认值）

1. **Linux 与 Windows 谁先交付真实环境验收？**  
   推荐默认：核心引擎从第一天起两平台 CI 同测；真实环境验收（门 C）**先在 Hong 日常主力机所在平台**进行；若无偏好，先 Windows（微信 4.x Windows 版社区资料最多，探查风险最低），Linux 紧随其后（主要差异仅在路径发现与监听）。

2. **REST 鉴权方式？**  
   推荐默认：Bearer token（0600 文件）用于 CLI/脚本；为未来浏览器 `EventSource` 预留"一次性登录 URL → HttpOnly + SameSite=Strict cookie"方案；不采用 token 放在查询串（易进日志/历史）。

3. **导出格式优先级？**  
   推荐默认：NDJSON（无损备份）> HTML（可读归档）> Markdown > CSV。

4. **`store.db` 是否默认加密？**  
   推荐默认：默认不加密但目录 0700/仅当前用户 ACL，并在 `doctor` 中检查是否启用全盘加密（LUKS/BitLocker）给出提示；提供 `--encrypted-store` 开关。理由：密钥与缓存同盘存放时，加密对同用户进程的防护有限，却增加复杂度与性能开销。

5. **明文镜像默认策略？**  
   推荐默认：`persist`（增量成本最低，满足 watch 延迟预算）；提供 `ephemeral`/`memory` 开关。

6. **事件日志保留时长？**  
   推荐默认：7 天或 100 万条取先到者；超出走 `sync.reset`。

7. **撤回消息的展示策略？**  
   推荐默认：保留已同步的原内容并标记 `revoked`，默认展示"已撤回"标签 + 可展开原文；导出时默认包含并标注（本人备份语义），可配置为不导出原文。

8. **全量对账周期？**  
   推荐默认：每 60 分钟一次，且在 `serve`/`watch` 启动时执行一次；空闲时才执行，不抢占增量。

9. **多账号并行 watch？**  
   推荐默认：支持，但每账号单写者流水线、共享一个事件总线（事件带 `account` 字段）；默认只 watch 最近活跃的账号。

10. **语音转码目标格式？**  
    推荐默认：OGG/Opus（体积小）用于预览，导出时可选 WAV（兼容性最好）。

11. **二进制许可与第三方依赖（SILK 解码器等）许可证兼容性？**  
    推荐默认：仅使用宽松许可（MIT/Apache/BSD）依赖；P5 前完成依赖许可审计。

---

*本文档只描述架构与取舍；所有【需探查】项须在 P0 阶段以结构报告核实后方可进入实现。*
