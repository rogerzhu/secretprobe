# secretprobe

[English](README.md) | **中文**

**快速检测代码库中密钥 / token 的扫描工具。**

secretprobe 用三种互补的检测器在你文件中找出疑似泄露的凭据——Shannon 熵、已知密钥格式
的正则规则库、内置弱口令字典——并给每条结果标注**置信档位**,让你一眼就能分流处理。

- **单一静态二进制**,仅一个依赖(`regex`),零配置。
- **35 条密钥格式规则**(AWS、GitHub、GitLab、Google、Stripe、OpenAI、Anthropic、私钥、
  JWT…)+ 编译期内嵌的 **21717 条弱口令字典**。
- **置信档位** `High` / `Medium` / `Low`——取决于检测器能多大程度确认"这是什么"。
- **text / JSON / CSV** 输出;26MB / 500 文件目录在 18 核上约 0.3 秒扫完。

## 构建

```bash
cargo build --release
# 二进制: target/release/secretprobe
```

需要 stable Rust 工具链。唯一依赖是 `regex`;弱口令字典编译期内嵌,无需任何配置。

## 使用

```bash
secretprobe -top 10 -ext go,py,js .     # 扫描目录,报告前 10 条
secretprobe -list-rules                  # 查看全部规则 + 字典说明
secretprobe -dict rockyou.txt .          # 附加外部字典(如 rockyou)
secretprobe -csv -top 20 my-folder file1 # CSV 输出
secretprobe -no-rules .                  # 纯熵模式
secretprobe -h                           # 完整参数说明
```

## 输出

每条结果带置信徽章(终端下为彩色):

```
High 4.880 [huggingface-access-token]: ./x.py:6 hf_abc…
Medium 4.369 [generic-password]: ./app.py:5 password="Xk9#…"
Low 5.056: ./misc.txt:9 MIIBVhIB…
8 findings: High 6 / Medium 1 / Low 1
```

- **text**——置信徽章 + 熵值 + `[规则名]` + `文件:行号` + 内容。
- **JSON**——每条含 `entropy`、`file`、`line_num`、`line`、`severity`
  (`high`/`medium`/`low`)、`rules` 字段。
- **CSV**——列 `entropy,file,line_num,line,severity,rules`。
- 统计行打在 **stderr**,不污染 stdout 数据流。

结果分两段:前 `-top` 条为熵排行;其后最多再追加 `-top` 条**仅规则命中**的行(按文件路径
+行号排序,与熵排行去重)。`-top 0` 时两者都为空。

## 工作原理

泄露的凭据长得千差万别:有的是随机串,有的遵循厂商特定格式,有的干脆就是个弱口令。
secretprobe 因此跑三个检测器并合并结果。

### 1. 熵检测——"这看起来是随机的"

每行按空白拆成字段。对每个字段,secretprobe 基于字符频率计算 **Shannon 熵**:

```
H = -Σ pᵢ · log₂(pᵢ)
```

其中 `pᵢ` 是字符 `i` 的相对频率。熵衡量随机性:大量不同字符近似均匀分布的字段得分高
(约 4–6 bit/字符),重复或有规律的文本得分低。密钥、token、哈希通常是高熵的,所以字段
按熵值排序,报告前 *N* 个。

单靠这个噪声较大,因此内置过滤器会剔除常见误报(URL、字母表串、base64 编码图片等)。
`-dumb` 可关闭过滤器。

### 2. 规则检测——"这是已知密钥格式"

独立地,每一行都会匹配 **35 条正则规则**,每条识别一种具体密钥格式——如 `AKIA…`(AWS
access key ID)、`ghp_…`(GitHub classic PAT)、`glpat-…`(GitLab PAT)、
`-----BEGIN … PRIVATE KEY-----`(PEM 私钥)、`hf_…`(Hugging Face token)。格式化的密钥可能
是低熵的,所以这一层能抓到熵检测漏掉的——并标出密钥类型。

两条无上下文的**通用**规则(`generic-password`、`generic-api-key`)按关键字抓凭据**赋值**
(`password = "…"`、`api_key: "…"`)——即使值不是可识别格式。

### 3. 弱口令检测——"这是坐实的弱凭据"

当 `generic-password` 规则命中时,赋值右侧的值会查内置的 **21717 条常见弱口令**字典
(多语种:英/中/日/韩/越;键盘序列、年份组合、`woaini1314` 这类拼音数字口令)。命中则追加
`weak-password` 标签。

这正是熵和格式规则都漏掉的:`password = "123456"` 熵低、无可识别格式,但它显然是个弱凭据。

### 置信档位

每条结果按"哪些检测器命中"分档——越能确认"这是什么",档位越高:

| 档位 | 判定 |
|---|---|
| **High**(红) | 命中具体密钥格式规则,或字典坐实弱口令 |
| **Medium**(黄) | 仅命中通用凭据赋值规则(类型未确认) |
| **Low**(灰) | 仅高熵、无格式命中(可能是密钥,也可能是噪音) |

## 规则库

### 云平台与 SaaS

`aws-access-key-id`、`google-api-key`、`stripe-secret-key`、`openai-api-key`、
`anthropic-api-key`、`sendgrid-api-key`、`npm-token`、`pypi-upload-token`、
`hashicorp-vault-token`、`docker-pat`、`postman-api-key`、`square-access-token`、
`mailchimp-api-key`、`mailgun-private-api-key`、`twilio-api-key`、
`huggingface-access-token`(`hf_`)、`digitalocean-personal-access-token`(`dop_v1_`)、
`gcp-service-account-key`(JSON 标记 `"type": "service_account"/"authorized_user"`)、
`azure-storage-account-key`(连接串 `AccountKey=`)、
`firebase-cloud-messaging-token`(遗留 FCM 服务器密钥 `AAAA…:…`)、
`gitlab-pat`(`glpat-`)

### GitHub token(按类型细分)

| 规则名 | 前缀 | 类型 | 风险 |
|---|---|---|---|
| `github-classic-pat` | `ghp_` | Classic PAT | 高(权限颗粒粗) |
| `github-fine-grained-pat` | `github_pat_` | Fine-grained PAT | 中(可限单仓库+强制过期) |
| `github-app-token` | `ghs_` | App Installation / Actions token | 中(不绑定员工账号) |
| `github-oauth-token` | `gho_` | OAuth access token | 中 |
| `github-user-to-server-token` | `ghu_` | User-to-server token | 中 |
| `github-refresh-token` | `ghr_` | Refresh token | 中 |

### 消息与凭证

`slack-token`、`slack-webhook`、`discord-webhook`、`telegram-bot-token`、
`jwt`、`private-key`(RSA/EC/DSA/OPENSSH/PGP/ENCRYPTED PEM)

### 通用(上下文)规则

`generic-api-key`、`generic-password`——关键字赋值检测。关键字边界放宽为
`(?:^|[^0-9A-Za-z])`,因此 `db_password`、`admin_pwd`、`config.password`、
`"password": "..."`(JSON)都能命中;`passwordless = true` 不会误命中。**误报率天然较高**
(测试固件、文档示例都会命中),用 `-no-rules` 或人工复核来分流。

### 弱口令字典

- 内嵌 21717 条去重条目(中英日韩越等多语种,含键盘序列、年份组合、`woaini1314`/`5201314`
  等中文数字口令),大小写不敏感精确匹配。
- 仅在 `generic-password` 命中时,对**赋值语句的值**查字典——绝不对任意单词查(那纯属噪音)。
  命中则追加 `weak-password` 标签。
- `-dict file1,file2` 附加外部字典(每行一条)。rockyou 等大字典(1400 万条)不内嵌,需要时
  自行下载后用 `-dict` 加载。
- 大字典加载已优化:单一小写集合(探测值统一小写后查,比"原文+小写"双集合省一半内存)、
  按行数预留容量(避免增量 rehash)、≥20 万行时在 stderr 打印进度。rockyou 全程约需 1GB
  内存、数秒加载时间。

## 性能

小基准树——26.6MB / 500 文件(18 核)实测:

| 场景 | 耗时 |
|---|---|
| 原生 macOS(规则开启) | ~0.27s |
| 原生 macOS(`-no-rules`) | ~0.07s |
| Docker 容器(规则开启,含 ~0.14s 容器启动) | ~1.0s |

真实规模——完整 Linux 内核源码 checkout(~2.1GB 源码,规则开启)在同一台机器上约 **23s**
扫完,共 20 条结果(1 High / 9 Medium / 10 Low)。此规模下吞吐主要受原始 I/O 与逐行规则
引擎支配,而非内存分配。

容器内比原生慢的主因是 musl 分配器。扫描热路径已不再承担 `HashMap` 的 getrandom 播种开销:
字符频率表是线程级复用、并改用固定种子哈希器(这同时让熵值逐位可复现),不再逐字段播种随机
哈希器。getrandom 只剩字典加载等一次性开销。其余优化:Top-K 结果对象延迟到入榜时才构造、
256KB 读缓冲。诊断:设置 `SECRETPROBE_TIMING=1`,stderr 会打印 walk/scan/post 各阶段耗时。

## 已知限制

- **camelCase 关键字**(`myPassword = "123456"`)不会命中通用规则——`regex` crate 不支持
  环视,无法在大小写变化处断边界。snake_case、kebab-case、点号、JSON 均可命中。
- **通用规则**有意保持较高噪声(见上);`Medium` 结果应视为"待复核队列"而非确认的泄露。

## 发行打包

`./release.sh` 一键构建全平台发行物到 `dist/`:

| 产物 | 平台 | 构建方式 |
|---|---|---|
| `secretprobe-*-aarch64-apple-darwin.tar.gz` | macOS Apple Silicon | 本机 rustc |
| `secretprobe-*-x86_64-apple-darwin.tar.gz` | macOS Intel | rustup 交叉目标 |
| `secretprobe-*-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64(静态) | Docker(rust:alpine amd64) |
| `secretprobe-*-aarch64-unknown-linux-musl.tar.gz` | Linux ARM64(静态) | Docker(rust:alpine arm64) |
| `secretprobe-*-checksums.txt` | — | 全部 tar.gz 的 SHA-256 |
| `secretprobe-docker-*.tar.gz` | — | `docker save`(可选) |

每个 tar.gz 含二进制 + README + LICENSE。Linux 产物为 musl 静态链接,零依赖可直接拷贝到任何
x86_64/ARM64 Linux。Docker 不可用时自动跳过 Linux 产物与镜像导出,只构建本机可产的部分。

## 许可证

MIT——见 [LICENSE](LICENSE)。
