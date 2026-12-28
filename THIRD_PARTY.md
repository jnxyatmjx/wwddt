# wxdt 第三方组件

wxdt 使用外部开发包提供的库。默认构建按系统或 vcpkg 的包配置链接，通常为动态链接。发布工作流启用 `WXDT_STATIC_DEPS=ON`，将下表三项静态链接到可执行文件。重新分发时，请随包保留本文、[项目 MIT 许可](LICENSE) 和 `licenses/` 目录。

| 组件与上游声明 | 用途与链接 | 分发要求 |
| --- | --- | --- |
| [OpenSSL 3.0 及以上](https://openssl-library.org/source/license/) · Apache-2.0 | 只链接 libcrypto，用于密码算法、摘要和随机数 | 随包附 [Apache License 2.0](licenses/Apache-2.0.txt)。保留适用的版权和归属声明，若上游提供 NOTICE，随附其中适用的声明。分发修改过的文件时显著标明改动。 |
| [SQLite](https://www.sqlite.org/copyright.html) · public domain | 链接 sqlite3，用于读取镜像、存储、事件和搜索 | 上游将交付的库置于公有领域，使用和分发无需署名或附带许可证。额外扩展和构建工具需单独核对。 |
| [Zstandard](https://github.com/facebook/zstd/blob/dev/LICENSE) · BSD-3-Clause | 链接 libzstd，用于解压消息。选择 BSD 许可 | 源码分发保留版权、条件和免责声明。二进制分发在随附材料中提供[完整文本](licenses/zstd.txt)。未经书面许可，不得使用 Facebook、Meta 或贡献者名义背书。 |

OpenSSL 由 The OpenSSL Project Authors 及其他贡献者开发。若自行链接 3.0 以前的版本，须另行核对该版本的 OpenSSL 和 SSLeay 许可。发布者应按实际链接版本核对[Apache 2.0 第 4 条](https://www.apache.org/licenses/LICENSE-2.0#redistribution)和随库提供的声明。

仓库没有内嵌上述库的实现。`src/core/zstd_api.h` 在系统缺少头文件时提供少量 C ABI 声明。wxkit 是用户单独安装的导入文件生成工具，ffmpeg 是可选的外部进程，二者均未链接或装入发布包。
