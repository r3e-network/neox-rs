# Neo X SDK 与轻节点验证记录

验证日期为 2026-12-12，构建环境为 Windows x64 MSVC。使用方法见
[SDK 文档](../../../crates/neox/sdk/README.md)。本轮通过只读 RPC、静态归档、本机和公网 ETH
会话验证区块头与证明，未向公网发送交易，也未使用验证人密钥。

## 验证对象与信任边界

| 模式 | 由客户端检查 | 使用前提 |
|---|---|---|
| 默认 SDK | 网络 ID、创世与所取区块头的哈希 | 普通余额、费用、调用和估算结果依赖 RPC |
| `signing` | 显式链 ID、交易字段、签名摘要、签名恢复地址 | 外部钱包持有密钥并批准交易，发送操作单独调用 |
| `light` | 区块头的父子关系、分叉规则、dBFT 见证、账户与存储证明、合约代码哈希、交易与回执根 | 从本地创世或可信检查点开始，信任 dBFT 法定人数 |
| `p2p` | 通过 Reth 的 ETH 客户端取得的原始区块头，复用上述验证 | 宿主管理连接、发现与同步目标 |
| `discovery` | 独立连接 ETH/69 节点，校验网络、创世、分叉和收到的区块头 | 直连 enode 或使用 Discv4 引导节点 |
| `kzg` | 交易包含性、版本化哈希、Blob 承诺和 EIP-4844 或 EIP-7594 证明 | 数据源能提供完整的 Blob，构建时启用原生 KZG 库 |
| `cli` | 通过 HTTP(S) 或可选的 ETH 同步并保存检查点，证明查询使用 RPC | 目录由一个写入者管理，重启时信任本地检查点 |

轻节点不执行 EVM，不参与出块，不证明任意合约调用结果或数据可用性。服务端可以延迟
提供新区块。由同一 RPC 提供的近期锚点只用于一致性检查。归档分段必须使用相同的边界
哈希才能拼接成从创世开始的连续验证。

## 主网归档

从主网创世到 8,387,250，连续验证了 **8,387,250 个后继区块头**。归档部分分成
21 段，前 20 段到 8,000,000，最后一段到 8,387,237。相邻两段共用同一高度和哈希，
每段的后继数量都等于终点减起点。末尾 13 个区块由 RPC 提供。合并后未出现缺口或重复
计数。共核对 32,572 个不同高度的哈希，含创世、32,569 个历史后继检查点和两个末端高度。
该连续范围覆盖主网 DKG、Anti-MEV、EthSignature、Prague 和 Osaka 激活高度。
随后从相同的 8,387,250 检查点通过 ETH 连续验证到 8,572,364，覆盖 8,530,000 的
PrepareRequestExtension 边界。新增 14 个核对高度，合计 32,586 个不同高度。
详见[独立 ETH 同步记录](2026-12-12-ETH-HISTORY.md)。

[header_archive](../../../crates/neox/node/examples/header_archive.rs) 只读打开 Reth
静态文件，读取前先检查最高可用高度。标准输入为严格递增的十进制高度与完整哈希，
至少两行。第一行是信任锚，每个中间区块头均须通过本地验证，每个给定高度还要比对哈希。
已验证错误检查点和超过归档上限的输入会被拒绝。

复现时可使用[本轮稀疏检查点](2026-12-12-MAINNET-CHECKPOINTS.txt)与自己的主网
静态文件快照。下例复验所有中间区块头，跳过本机额外的 32,548 条密集比对记录。
稀疏检查点用于回归测试，生产环境应独立确认信任锚。示例中的 `outputs` 为本机回放数据。

```powershell
. "$env:TEMP\neox-msvc-env.ps1"
$archive = "outputs/replay-20261116"
$rows = Get-Content docs/neox/reports/2026-12-12-MAINNET-CHECKPOINTS.txt
cargo build --locked -p reth-neox-node --example header_archive
if ($LASTEXITCODE) { throw "archive build failed" }
cargo build --locked -p neox-sdk --features cli --bin neox-light
if ($LASTEXITCODE) { throw "light client build failed" }
$rows[0..($rows.Count-2)] | .\target\debug\examples\header_archive.exe mainnet "$archive/datadir/static_files"
if ($LASTEXITCODE) { throw "archive verification failed" }
$start, $anchor = $rows[-2].Split(' ')
$end, $expected = $rows[-1].Split(' ')
$tip = .\target\debug\neox-light.exe --chain mainnet --rpc https://mainnet-1.rpc.banelabs.org `
  --anchor-height $start --anchor-hash $anchor --to $end
if ($LASTEXITCODE -or "$tip" -notlike "*height=$end hash=$expected *") { throw "RPC suffix mismatch" }
```

归档可读上限为 8,387,237。8,000,000 到该高度共逐个验证 387,237 个后继区块头，
核对 32,551 个哈希，包括 8,000,000、8,039,772、32,548 个旧同步记录和末端哈希。
旧同步记录分布在 8,063,175 至 8,096,057 之间。稀疏检查点之间的高度仍逐一验签。
密集列表按原顺序使用 UTF-8 和 LF 保存，末行带换行，SHA-256 为
`5611b2f89ed9022537ae5e39ca95d5774471202c84e7681ca971978d9cabc27b`。

| 高度 | 哈希 | 核对方式 |
|---:|---|---|
| 8,000,000 | `0xacb19c491896f7ae48a58668803f382ccd5ba2154fe86543288720498694dc6f` | 旧归档检查点 |
| 8,387,237 | `0xfe22e39b419a4b79da76ad6d47f8c2c4aeedc2e5852087f819a59b2cfcf984c6` | 静态文件与 RPC |
| 8,387,250 | `0x526b4d1f380ff053ded109cf79138e4712ebb6e3bad8628eea025c2a2d2f87b4` | RPC 与 2026-11-23 回放日志 |

末尾 13 个区块使用 `neox-light` 从已比对的 8,387,237 哈希继续验证。8,387,250
的状态根为 `0xad5b2d82b2e7382a9ac7b26740c2d4c34700a24d5d0621ae2691272232b61ef8`。
该值来自已验签的区块头，本轮没有重新执行这段交易来推导状态根。

## 公开网络抽样

[历史样本](../../../crates/neox/sdk/tests/fixtures/history.json)固定了 12 个区间的起止哈希。
下表每个起点都是该次测试的锚点，区间之间未自动连接。

| 网络 | 高度区间 | 检查内容 |
|---|---|---|
| 主网 | 0 → 100 | 本地创世起步 |
| 主网 | 3,623,039 → 3,623,040，3,749,759 → 3,749,760，4,720,787 → 4,720,788 | DKG、Anti-MEV 与 EthSignature、Prague 边界 |
| T4 | 2,087,992 → 2,088,008，3,749,992 → 3,750,008 | Anti-MEV、EthSignature 边界 |
| 主网与 T4 | 8,529,992 → 8,530,008，11,387,992 → 11,388,008 | PrepareRequestExtension 激活前后的区块头连续性 |
| 主网与 T4 | 8,570,900 → 8,570,932，11,569,000 → 11,569,032 | 连续两批区块头 |
| 主网与 T4 | 8,571,115 → 8,571,117，3,749,908 → 3,749,910 | 签名交易、回执与可离线验证的双重包含证明 |

两条网络的回执都位于索引 0，执行成功，各有 2 条日志，累计用气分别为 119,077
和 119,216。测试分别重建完整的交易树、回执树，并将两个证明绑定到同一个 RLP
索引，在本地已认证的区块头上再次验证。测试还从近期区块读取治理合约
`0x1212000000000000000000000000000000000001` 的账户、零号槽和字节码，
验证状态根与代码哈希。公开区块头无法重建所有共识提案消息，相关向量见
[提案恢复报告](2026-12-12-BLOB-RECOVERY.md)。

```powershell
. "$env:TEMP\neox-msvc-env.ps1"
$env:NEOX_MAINNET_RPC = "https://mainnet-1.rpc.banelabs.org"
$env:NEOX_T4_RPC = "https://neoxt4seed1.ngd.network"
cargo test --locked -p neox-sdk --all-features -- --include-ignored
```

## 跨实现检查

使用 [基线清单](../source-baseline.toml) 中固定的 Neo X Geth 提交
`3255f57de8526ce8560c602ed9c00fa7703b99df`。在该 Go 模块中运行仓库内的两个导出器，
其中 `$repo` 指向本仓库的绝对路径。以 UTF-8、LF 和单个文件末尾换行保存标准输出，
与清单中的 SHA-256 对照。

```powershell
$env:CGO_ENABLED = "0"
$env:GOWORK = "off"
go run "$repo/docs/neox/vectors/geth-exporter/signing/main.go"
go run "$repo/docs/neox/vectors/geth-exporter/receipt/main.go" "$repo/crates/neox/sdk/tests/fixtures/signing.json"
```

签名向量覆盖 47,763 和 12,227,332 两个链 ID，各有 EIP-155、2930、1559、4844 和
7702 五种签名。Rust 对照摘要、签名编码、交易哈希与恢复地址。第二个导出器使用前五笔
合成交易和对应的合成回执建立两棵有序树。Geth 先用 `DeriveSha` 复核树根，再用
`VerifyProof` 验证每条路径。Rust 复核两棵树的根以及全部 10 条路径的 RLP 摘要。
合成交易共用 nonce，仅用于测试编码和树结构。另有 130 笔交易的测试覆盖索引 0、1、
127、128、129 的 RLP 排序。

## 公网 ETH 传输

主网和 T4 均通过 `--discover --to 1` 从内置引导节点启动，返回的首块哈希与状态根和
本地样本一致。继续用 [历史样本](../../../crates/neox/sdk/tests/fixtures/history.json)
的起始高度与哈希作为锚点，主网 7 个窗口、T4 5 个窗口共计 235 个后继区块头，
最终 12 个终点哈希均匹配。窗口之间有空档，不能视作从创世连续同步至链头。

首轮在每个窗口的最后一个区块前退出并重启，其中 5 个窗口完成，另外 7 个在建立
连接时遇到断流、超时、无共同能力或对端已满。为发现模式加入一次 30 秒退避重试后，
对同一网络的启动间隔设为至少 33 秒，逐个用单次进程补跑这 7 个窗口，均到达目标。
两次运行的启动间隔和进程数不同，不能据此单独量化退避对成功率的影响。
主网 8,571,117 与 T4 3,749,910 的回执通过 `--rpc` 提供，与 ETH 下载并验证的区块头
一同校验，交易索引、执行状态、累计用气和日志数符合上文记录。

接近链头的两次独立抽查使用 `--discover --limit 256 --rpc`，查询上述治理合约
账户和零号槽。主网从 8,571,957 同步到 8,571,966，T4 从 11,571,998 同步到
11,572,006。两个终点的区块哈希和状态根均与相同高度的 RPC 返回值一致，本地校验
两个账户的证明均通过，零号槽的值均为 1。起始哈希取自对应 RPC，结果只说明这一段
与指定锚点一致。

独立 ETH 模式允许三个请求并行，每次最多请求 1,024 个头，按高度顺序每 16 个头一组验证。
回环测试在首个响应中破坏第 17 个，备用节点接到的首个请求从第 17 个开始，数量为 1,008，
随后单独返回第 1,025 个。另一个用例在首批完成后断线，备用节点只提供第 1,025 个。
提前到达的重复响应和超量响应均被拒绝。无响应的引导节点通过虚拟时钟测试，两个 15 秒发现等待和一次
30 秒退避后返回错误，检查点保持不变。

跟随模式下，节点报告已到链头时，客户端检查其他直连节点，每分钟最多额外尝试一个已发现的节点。
回环命令行测试中，首次握手中断后客户端等待 5 秒重连，收到错误响应编号后立即退出。
RPC 和 ETH 分别验证了来源切换后仍保留校验错误的情形。更换已验证的 ETH 链头时，
同一网络上的证明查询可复用 RPC 连接，创世哈希不一致时拒绝复用。

## 本地 ETH 传输

`cargo test --locked -p reth-neox-node --test header_peer` 在回环地址建立两个 Reth
测试节点之间的真实 ETH 会话。两端各有独立的内存数据源，只有远端持有第 1 个区块头。
分别使用主网、T4 的链配置，从各自的创世验证到高度 1。独立测试还覆盖短回复、空回复、
过量、乱序、错误签名、请求排队超时和切换来源后的续传。混合模式在 P2P 超时后保留前
两个区块头的验签进度，可以直接从 RPC 下载第 3 个区块头。

启用 `discovery` 后，`PeerClient` 在两个网络的回环测试中分别直连 Reth 请求处理器，
从创世同步首块，再通过完整哈希恢复。独立的回环测试用 UDP 发现节点并在同一 TCP
连接上连续请求区块头，验证了节点落后、错误网络、响应 ID 不匹配、无效父哈希、过量回复、
切换直连节点和失败后保存已验证进度等情形。默认 SDK 和 `cli` 单独构建时不启动发现服务。

### 与 Neo X Geth 互通

[Go 回环测试](../vectors/geth-exporter/light/neox_light_test.go) 在固定版本的
`p2p.Server` 中启用 ETH/69。Geth 使用自己的创世文件、分叉过滤器、握手及 RLP
编码器。区块头由测试代码提供，Rust 进程只收到回环 enode、网络、目标、检查点目录和
可选锚点。主网与 T4 各有四次独立连接，分别测试首块下载、首块恢复、升级窗口下载和
窗口终点恢复。八次均通过，最终高度、哈希和状态根与 Go 端一致。

两个升级窗口分别覆盖主网 8,529,992 至 8,530,008 和 T4 11,387,992 至 11,388,008。
Go 端用只读 RPC 取得每组 17 个区块头，核对两端固定哈希及中间父子关系。Rust 端从
给定锚点通过 ETH 下载并验证 16 个后继区块头。省略两个 RPC 环境变量时仅运行首块与
重启测试。该测试不包含完整 Geth 节点的区块执行或验证人出块流程。

在本仓库根目录执行以下命令，`NEOX_GETH_ROOT` 指向上述固定版本检出目录。

```powershell
. "$env:TEMP\neox-msvc-env.ps1"
cargo build --locked -p neox-sdk --features cli,discovery --bin neox-light
$env:NEOX_RS_ROOT = $PWD.Path
$env:NEOX_LIGHT_BIN = (Resolve-Path target/debug/neox-light.exe).Path
$test = Join-Path $env:NEOX_RS_ROOT "docs/neox/vectors/geth-exporter/light/neox_light_test.go"
go -C $env:NEOX_GETH_ROOT test -mod=readonly -count=1 -v $test
```

## RPC 扩展与 Blob

两个公开端点均返回优先费 `0x4a817c800`，高度 1 的 Blob 查询均返回 `null`。
两个端点对 `neox_dbftStatus` 返回 `-32601`。SDK 保留该错误，避免与正常返回空状态混淆。
节点单元测试使用真实的 `DbftNodeInfo` 与 Blob RPC 序列化结果，逐项验证 SDK 解码和再编码。
`cargo test --locked -p neox-rs rpc_sdk_reads_node_extensions_over_http` 在进程内启动 HTTP 服务，
使用节点实际注册的六个只读方法，标准链 ID 和创世查询由测试提供。SDK 能读取从空状态到观察者
再回到空状态的变化、两项 Policy 参数、缓存命中与未命中、完整 Blob 与 32 字节前缀。
该测试使用内存链和临时附件库。独立全节点启动与终止脚本未获自动审批，未验证独立进程的启动流程。

KZG 测试使用合成区块与本地生成的承诺和证明，分别检查两种证明格式。测试包含缺失附件、
错误区块、修改 Blob、修改承诺、修改证明和重试其他来源。未对公开网络的真实 Blob 交易作可用性结论。

## 私链轻节点

`neox-light --genesis <FILE>` 从可信的 Neo X 创世文件读取验证节点集和分叉配置。
内置 `--chain` 和 `--discover` 与该选项互斥。自定义网络可用 RPC、直连 ETH 节点
或显式配置的引导节点。私链检查点文件名同时包含链 ID 和创世哈希。
测试使用与主网相同的链 ID 和独立的创世块，验证了重启续传和错误配置不会覆盖主网检查点。

[私链混合验证](2026-12-12-MIXED-VALIDATION.md)还从同一份创世文件分别启动了
RPC 与 ETH/69 两个轻客户端。Rust 观察节点默认 `--rpc.eth-proof-window 0`，
当请求高度落后链头时返回 4444。保留已验证的检查点后，可以在其他 RPC 上
请求同一高度的证明，校验使用本地已验证的状态根。

## 本地检查结果

| 检查 | 结果 |
|---|---|
| SDK 全部特性，启用公网只读用例 | 75 项通过，含 8 项文档测试 |
| SDK 单独启用默认、signing、light、p2p、discovery、kzg | 分别通过 14、17、42、46、59、43 项，后四组各有 2 项公网测试默认忽略 |
| 仅启用 cli | 49 项通过，2 项公网测试默认忽略 |
| Neo X 的 8 个核心包 | 478 项通过，包括两个网络的 ETH 回环传输和节点 RPC 联调 |
| 交易池 | 299 项通过，2 项文档测试默认忽略 |
| 兼容性工具 | 84 项 Python 测试通过，Go DKG 辅助工具测试通过 |
| 质量检查 | 上述 10 个 Rust 包全目标、全特性 Clippy 通过，工作区 nightly rustfmt、Zepter、涉及的 TOML 格式、actionlint 及 Go 导出器格式检查通过 |

各特性组合的用例有重叠，未累加。Cargo 仍报告工作区已有的 `ahash`、`reth-trie-dst`
清单提示和 `proc-macro-error2` 未来兼容性提示。独立的外部 Rust 项目通过路径依赖引入 SDK，
编译并验证主网第 1 个区块头，结果与公开 RPC 一致。SDK 启用全部特性后的普通依赖树中
不含完整 Reth 网络、节点构建器、数据库提供者、MDBX 或 RocksDB。

上述 10 个包的 stable Clippy 使用 `-D warnings`。同范围的 nightly Clippy 也完成了检查，
仍有工作区 lint 更名与上游依赖提示。整个工作区的 `--all-features` 会额外引入
`gmp-mpfr-sys 1.7.1`，其构建脚本明确拒绝 Windows MSVC，未能在此主机完成。

Windows 的默认 `make update-book-cli` 在 JIT 依赖处缺少 LLVM 22 的 `llvm-config`。
关闭 JIT 并保留其余默认特性后，使用该构建在临时目录生成了 69 个 Reth CLI 页面。
其中 67 页的默认日志路径展开为 Windows 本地路径，统一该路径后全部与仓库一致。
独立的 `neox-light` 用法收录在 [SDK 使用说明](../../../crates/neox/sdk/README.md)。

## 发布边界

本次验证覆盖 SDK 与轻节点的读取和本地校验路径。两网连续区块头验证范围详见
[独立 ETH 同步记录](2026-12-12-ETH-HISTORY.md)。[混合网络验证记录](2026-12-12-MIXED-VALIDATION.md)单独列出
跨客户端同步、追踪、精简存储、升级与回滚的实测范围。
完整发布条件见[发布检查](../README.md#remaining-release-gates)。
