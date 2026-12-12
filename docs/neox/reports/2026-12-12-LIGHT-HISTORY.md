# Neo X 轻节点历史区块头同步验证

## 性能

在 Windows x64 MSVC 环境中，依次运行本轮修改前保留的开发构建、修改后的开发构建以及关闭 LTO 的优化构建。
[基准程序](../../../crates/neox/sdk/benches/history.rs)使用本机 HTTP 服务和七验证人合成链。
每次从创世同步到高度 128，每个区块有五个 ECDSA 签名。连接检查与生成签名不计时。
每组预热一次，取后续五次的耗时中位数。附加延迟按每次 HTTP 请求计算。

| 构建 | HTTP 请求数 | 无附加延迟 | 附加 10 ms |
|---|---:|---:|---:|
| 原开发构建，单次请求一个区块，最多四个并发 | 128 | 1,604.90 ms | 2,413.30 ms |
| 新开发构建，每批最多 16 个区块头 | 8 | 264.73 ms | 282.53 ms |
| 新优化构建，关闭 LTO | 8 | 65.00 ms | 170.60 ms |

开发构建的两组加速比分别为 6.06 和 8.54。批量传输将 HTTP 请求数减少了 93.75%，
服务端仍处理 128 次 JSON-RPC 方法调用。每轮都核对高度与最终哈希
`0x18edc55dddc0f31af535d55d19ad58e8e4b610bfc5ab8c86dc8d902ec40ef14e`。
链上区块大小、节点负载、网络延迟和可用 CPU 都会影响实际耗时。未测量公网主网全历史同步。

在仓库根目录配置好构建环境后，可运行以下命令复测当前实现。

```powershell
. "$env:TEMP\neox-msvc-env.ps1"
cargo bench --locked --profile dev -p neox-sdk --features light --bench history
$env:CARGO_PROFILE_RELEASE_LTO = "off"
cargo bench --locked --profile release -p neox-sdk --features light --bench history
```

## 共识与故障处理

[同步实现](../../../crates/neox/sdk/src/light/history.rs)最多预取下一批。每个区块头都要通过高度、
哈希、独立规则及父子关系验证。批内可以并行验签，整批成功后才按高度更新检查点。
[回归测试](../../../crates/neox/sdk/tests/light/history.rs)覆盖仅提供区块头的服务、仅提供区块的服务、
禁用批量请求、批量请求数量受限、预取失败以及多个签名同时失效。

[Neo X Geth 基线](../source-baseline.toml)的 `consensus/dbft/dbftutil/util.go`
中，`ThresholdSigners` 要求 34 字节前缀、48 字节公钥和 96 字节签名。
原先按单验证人 ECDSA 格式计算的 119 字节上限导致第 17 个合成区块被拒绝，
错误为 `ExtraDataExceedsMax { len: 178 }`。共识引擎现在按两种格式中较大的长度设置上限。
单、四、七验证人的上限分别为 178、309、499 字节。解码时仍严格检查所选格式的实际长度。

合成网络在高度 16 由 ECDSA 签名承诺下一批使用的 BLS 公钥，在高度 17 启用门限签名，
在高度 19 切换到 V2 编码，在高度 21 验证备用 ECDSA 签名。
V1 使用取负的 G2 聚合签名，V2 使用标准编码，与 Geth 的 `consensus/dbft/light/verifier.go` 一致。
篡改高度 19 的状态根并重算区块哈希后，客户端仍在高度 19 拒绝该批，保留高度 16 的检查点。
这些高度专用于测试。

## 检查结果

- Neo X 八个核心和节点包共 468 项测试通过。
- SDK 默认、`light`、全功能配置分别通过 6、25、29 项测试，包含文档示例。各配置覆盖范围重叠。
- SDK 和共识引擎的全功能 Clippy 严格检查、整个工作区的 nightly 格式检查、轻节点库独立编译和 CLI 构建通过。
- Python 工具测试在 WSL Ubuntu 24.04 下通过 70 项。
