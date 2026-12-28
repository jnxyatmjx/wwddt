# P2 Windows 实机核对清单

**验证状态（2026-12-28）**　Windows 微信 4.x 真机全链路验证已通过，覆盖密钥导入、同步和查询。P6 开始前 Linux 与 Windows 的 CTest 均为 24/24。该结果限于已测环境，下面保留早期 probe 的观测和未逐项核实的字段。

表名、字段名和候选顺序来自 [wechat4_default_v1](src/core/adapter.cpp)。本文未收录完整实机指纹。建议先在本机运行 `wxdt doctor --probe --root PATH --json`，再用本机抽查核实语义。结构报告不能验证撤回状态码、发送方向等具体含义。不要分享明文库、密钥或聊天查询输出。

## 2026-12-28 Windows 真机 probe 历史记录

微信 4.x 的 `contact/contact.db` 中，`contact` 已正确绑定。实测群成员相关结构如下。

| 表 | 观测到的列 | 读取规则 |
| --- | --- | --- |
| `chat_room` | `id INTEGER PRIMARY KEY, username, owner, ext_buffer` | 用 `username` 核对群身份。整数成员模式下不拆分 `ext_buffer`，其编码仍待核实。 |
| `chatroom_member` | `room_id INTEGER, member_id INTEGER` | 两端分别按本库 `name2id.rowid` 查找用户名。 |
| `name2id` | `username` | 使用 SQLite 隐式 `rowid`，与消息分片的发送者映射分开。 |

尚未确认 `chat_room.id` 与 `name2id.rowid` 是否共用编号。保留能解析的成员，查不到、类型不符或群名无法核对时跳过该行，并在 probe 中标记 `chatroom_member` 和联系人库降级。报告只给出结构性警告，不输出 ID 或用户名。禁止按数字相等直接关联 `chat_room.id`。缺少可选群表时按 Profile 的群后缀核对。

`message_0.db`、`biz_message_0.db`、`message_resource.db`、`message_fts.db` 的物理大小依次为 10、30、30、50 MiB，分别从第 19、22、25、73 页首次报 HMAC 错误。尾部预分配仍待逐库验证。运行 `wxdt sync --mirror-only --root PATH --out PRIVATE_DIR --json`，比较 `main_pages`（物理页数）、`effective_pages`（主库有效页数）和 `pages`（回放 WAL 后的镜像页数）。只有首页验证通过、页大小为 4096、变更计数器与 version-valid-for 一致、声明页数在有效范围内且剩余整段全零时，才会扣除预留尾部。另需核对 `hmac_failures` 和 `integrity_check`。

### 图片媒体实测

2026-12-28 Windows 真机样本中，已定位的图片 `.dat` 全部带 V2 文件头，媒体状态均为 `key_missing`。索引中的文件大小与磁盘实测一致。核对时将这类记录与路径未命中的 `missing` 分开统计。该样本未验证 V1，也未验证 V2 解码成功。

V2 需要账号对应的图片密钥。当前版本未实现从 `kvcomm` 离线推导或从图片尾部恢复未知密钥。V1 固定密钥解码仅用合成样本核对，支持无 XOR 尾段的文件。升级后以普通 `sync` 复查旧状态，核对 `available`、`thumbnail_only` 和 `key_missing` 的变化以及重复同步是否产生多余的 `media.updated`。报告只记录状态和计数。

## 表与字段

候选名称按 ASCII 大小写不敏感匹配。列有多个匹配时取下列候选中的第一个。可选表不存在时允许跳过，表存在但缺必需列时报告降级。消息表的必需性按所有分片合计判断。

### contact

1. 必需表 `contact` `WCContact` `rcontact`。
2. `username` 必需 `username` `user_name` `usrName` `wxid`。
3. `alias` 可选 `alias` `alias_name` `m_nsAliasName`。
4. `remark` 可选 `remark` `con_remark` `conRemark` `m_nsRemark`。
5. `nickname` 可选 `nick_name` `nickname` `m_nsNickName`。
6. `contact_type` 可选 `local_type` `type` `contact_type` `m_uiType` `verify_flag`。
7. `avatar_url` 可选 `small_head_url` `big_head_url` `avatar_url` `head_img_url` `m_nsHeadImgUrl` `smallHeadImgUrl` `bigHeadImgUrl`。

### chatroom

8. 可选表 `chatroom` `chat_room` `chatroom_info` `GroupContact`。
9. `username` 必需 `chatroom_name` `username` `user_name` `room_name` `usrName`。
10. `owner` 可选 `owner` `room_owner` `chatroom_owner`。
11. `members_blob` 可选 `member_list` `members` `user_name_list` `room_data`。仅在缺少这些列且未绑定整数成员表时，尝试将 `room_extension`（`ext_buffer`）作为旧版成员列表读取。
12. `display_names` 可选 `display_name_list` `member_nick_list` `room_nick_list`。

### chatroom_member

13. 可选表 `chatroom_member` `chatroom_members` `room_member`。
14. 优先绑定完整的文本用户名对。群名候选为 `room_username` `chatroom_name` `room_name` `chatroom`。
15. 成员名候选为 `member_username` `username` `user_name` `wxid`。文本列不齐时需同时有 `room_id`、`member_id` 和可用的同库 `name2id` 映射。
16. `group_nickname` 可选 `group_nickname` `display_name` `member_nickname` `nick_name` `room_nick`。

### session

17. 必需表 `SessionTable` `session` `rconversation` `SessionAbstract`。
18. `username` 必需 `username` `user_name` `usrName` `strUsrName` `talker` `conv_id`。
19. `summary` 可选 `summary` `digest` `content` `strContent` `last_msg_summary`。
20. `last_timestamp` 可选 `last_timestamp` `sort_timestamp` `last_time` `nTime` `update_time` `timestamp` `conversationTime`。
21. `unread_count` 可选 `unread_count` `unread_cnt` `nUnReadCount` `unReadCount` `unread`。
22. `last_msg_type` 可选 `last_msg_type` `last_msg_local_type` `msg_type` `nMsgType`。
23. `last_msg_sender` 可选 `last_msg_sender` `last_sender_display_name` `sender`。

### name2id（消息分片）

24. 可选表 `Name2Id` `wxid_map` `user_id_map`。
25. `id` 必需 `id` `user_id` `local_id` `name_id` `rowid`。
26. `username` 必需 `user_name` `username` `usrName` `wxid` `name`。

### message

社区 Windows 真机报告确认了以下八个列名，仍待本机复核。每个字段优先匹配同名列，包括 `local_id`、`server_id`、`create_time`、`local_type`、`message_content`、`compress_content`、`real_sender_id` 和 `packed_info_data`。其余别名保留作兼容回退。

27. 必需表名前缀 `Msg_`。
28. `local_id` 必需 `local_id` `localId` `mesLocalID` `msg_id` `id`。
29. `server_id` 可选 `server_id` `msgSvrID` `mesSvrID` `svr_id` `server_seq`。
30. `local_type` 必需 `local_type` `type` `mesType` `msg_type`。
31. `sort_seq` 可选 `sort_seq` `seq` `create_seq` `msgSeq`。
32. `create_time` 必需 `create_time` `createTime` `mesCreateTime` `timestamp`。
33. `real_sender_id` 可选 `real_sender_id` `sender_id` `des_id` `name_id`。
34. `sender_username` 可选 `sender_username` `sender` `real_sender` `talker_wxid` `from_username`。
35. `is_sender` 可选 `is_sender` `isSend` `is_self`。
36. `status` 可选 `status` `mesStatus` `msg_status` `flag`。
37. `message_content` 必需 `message_content` `content` `strContent` `mesContent`。
38. `compress_content` 可选 `compress_content` `compressed_content` `CompressContent`。
39. `packed_info_data` 可选 `packed_info_data` `extra_buf` `bytes_extra` `BytesExtra` `ext_info`。用于提取本地图片哈希候选，二进制结构【需探查】。

## 路径、身份与数据语义

40. 从账号的 `db_storage` 下识别 `contact/contact.db`、`session/session.db`、`message/message_N.db` 和 `message/biz_message_N.db`。社区 Windows 真机报告中的两类消息分片使用相同规则，N 为非空十进制数字串。仍待本机复核分片范围和序号重叠情况。
41. 每个分片可有多张消息表，同一会话可出现在多个分片。表名为 `Msg_` 加 username 的 UTF-8 字节的 MD5，恰好 32 位十六进制。验证是否存在不同输入规范。
42. 分片尾部数字用于排序。同一非零服务器 ID 跨分片冲突时，暂以较大分片序号为新，序号相同再比较本地 ID。验证分片迁移时的先后次序。
43. `local_id` 为表内单调递增整数，适合作增量水位。核对重建、回填、跳号和 ID 重用。
44. `server_id` 为 64 位整数，非零时在同一账号、会话内唯一。核对 `server_seq` 是否也能作此标识。缺失时使用分片、本地 ID 与创建时间构造兜底 ID。
45. 同秒消息按 `sort_seq` 排序，无此列时用零，再按分片序号和本地 ID 排序。
46. 会话活跃时间与消息创建时间使用 Unix 秒或毫秒。当前将大于等于 10¹² 的值除以 1000。核实是否存在微秒等其他单位。
47. 群标识以 `@chatroom` 结尾，群名取联系人显示名。备注优先于昵称，再回退 username。
48. `gh_` 前缀标识公众号。仅保留可识别的公众号联系人，不导入其会话与消息。
49. 内置系统号为 `weixin`、`fmessage`、`newsapp`、`notifymessage`、`qmessage`、`floatbottle`、`medianote`、`brandsessionholder`、`brandservicesessionholder`。
50. 联系人标志位的含义尚未核实，保留原值。头像列仅作引用。
51. 群成员列表和群昵称列表按位置对应，分隔符候选依次为分号、BEL（0x07）、换行、逗号。需核实 `room_data` 或 `ext_buffer` 是否为二进制编码。独立群成员表中的非空昵称优先。
52. 群发送者优先取独立用户名列，再用整数发送者 ID 查同分片 Name2Id，最后尝试内容前缀。核实是否需要其他关联方式。
53. 消息分片内 Name2Id 的显式整数列优先，缺失时尝试 SQLite 隐式 `rowid`。核对实际映射与起始编号。
54. 群正文前缀为 2 至 64 个英文字母、数字或 `_ - @` 组成的标识，后接冒号与 LF 或 CRLF。核对与独立列同时存在的情况。
55. `is_sender=1` 视为本人发送，0 视为对方。核实旧版本是否反向。当前不从账号目录名推断 self_username。
56. 原地撤回状态码候选为 5、10002。核实这些值是否可能是普通发送状态。
57. 类型码为 64 位整数时，低 32 位为主类型，高 32 位可能是子类型。核对 1 文本、3 图片、34 语音、42 名片、43 视频、47 表情、48 位置、49 应用、50 通话、10000 系统、10002 撤回或其他系统消息。
58. 应用 XML 的 `appmsg` 位于根或根的直接子节点。核对 `type/title/des/url/filename`、`appattach` 下的 `filename/fileext/totallen`，以及 `refermsg` 下的 `type/svrid/fromusr/chatusr/displayname/content`。文件名缺失时可回退标题，引用按同会话服务器 ID 关联。
59. 应用子类型暂按 3 音乐、5 链接、6 文件、19 聊天记录、33 和 36 小程序、57 引用、2000 转账、2001 红包处理。
60. 撤回通知候选为类型 10002 的 `sysmsg`，属性 `type=revokemsg` 或含 `revokemsg` 子节点，目标为 `newmsgid`，提示文本为 `replacemsg`。
61. 内容可为 UTF-8 文本、XML 或二进制。核对主列和独立压缩列的使用条件。当前优先读取主列，主列为空、空白或仅含群发送者前缀时读取独立压缩列。标准 zstd 帧限长解压，默认上限 16 MiB。zstd 可跳过帧、LZ4、gzip 保留长度并标记为不支持。核实附加二进制列的实际格式。
62. 已验证的 schema 指纹集为空。探查匹配候选且未缺必需项时返回 `compatible`，人工核实指纹加入集合后才可能返回 `verified`。

## 大库、媒体与索引复核

以下规则依据社区 Windows 真机报告，尚待本机复核。仅记录结构与计数。

63. 检查超过 1 GiB 的库在偏移 `0x40000000` 的第 262145 页是否整页全零。仅该位置的完整零页透传，主库、已提交 WAL 和增量镜像采用相同规则。
64. 图片目录按 `msg/attach/<md5(会话 username)>/<YYYY-MM>/Img/` 定位。对照 `<哈希>.dat`、`<哈希>_t.dat` 和 `<哈希>_h.dat`，分别核实 `original`、`thumbnail` 和 `hd`。年月暂用消息时间的本地月份，尤其要核对跨月和延迟下载。
65. 【需探查】暂从 `packed_info_data` 中提取最多 16 个不同的连续 32 位 ASCII 十六进制串，转小写后按出现顺序匹配文件名。核实字段边界、多个候选的含义和优先级。消息 XML 的 `md5` 是 CDN 内容摘要，不参与本地定位。无匹配时回退到显式路径、文件名和有界目录扫描。
66. 用 `doctor --probe` 查看每库 `integrity_check`。声明使用 `MMFtsTokenizer` 的 FTS5 库逐物理表检查，含 `*_data`、`*_idx`、`*_content`、`*_docsize`、`*_config` 等影子表。全部通过时报告 `complete_with_index_gaps`，虚拟索引语义仍未验证。任一物理表检查失败均报告 `failed`。核实真实虚表声明、影子表布局和本机 SQLite 版本。
