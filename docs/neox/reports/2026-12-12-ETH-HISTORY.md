# Neo X 独立 ETH 历史验证

本轮在 Windows x64 MSVC 环境中，用 `neox-light` 从内置 Discv4 引导节点发现 ETH/69
对端。区块头来自 ETH，本地按高度依次验证并保存检查点。另用只读 RPC 按区块号查询，
比较区块哈希和状态根。两条路径可能连接同一运营方，RPC 对照只能说明结果一致。
轻节点依赖本地链配置、起始锚和 dBFT 法定人数，不重放 EVM。

## 主网

从[归档与 RPC 已连续验证的检查点](2026-12-12-SDK-VALIDATION.md#主网归档)
8,387,250 开始，按哈希重新获取锚点，再连续验证 184,756 个后继区块头，用时
69.42 秒。13 个新增检查点与 `https://mainnet-1.rpc.banelabs.org` 一致。
复制 8,572,006 检查点到新目录，用最终优化构建重启后继续验证 358 个头，用时 5.64 秒。
合并后从创世覆盖到 8,572,364，衔接高度只计一次。

| 高度 | 区块哈希 |
|---|---|
| 8,387,250 | `0x526b4d1f380ff053ded109cf79138e4712ebb6e3bad8628eea025c2a2d2f87b4` |
| 8,530,000 | `0x90c8bc6dd4fabf81b60eb9234957368d40cc3612baad325e30f72f3342987c43` |
| 8,572,006 | `0x8ae6db40ab6712ff22e8c900024a3d41097efa5f9fc768c63ceda442cb8c09eb` |
| 8,572,364 | `0xfaa2e2fc3d08d47f85980de6686cb9220635af9c0acd93f7ea4166b344143baf` |

8,530,000 是 PrepareRequestExtension 边界。区块头连续性与
[共识消息互通](2026-12-12-BLOB-RECOVERY.md)由不同用例覆盖。

## T4

从本地创世开始，每次重启都沿用同一目录，并检查前一段的结束哈希和下一段的起始哈希。
从创世连续验证到 11,573,096，34 个检查点的区块哈希和状态根与
`https://neoxt4seed1.ngd.network` 一致。包括 Anti-MEV、EthSignature、
PrepareRequestExtension 激活高度 2,088,000、3,750,000、11,388,000 前后的检查点。

| 起点 → 终点 | 后继数 | 每轮上限 | 构建与传输 | 耗时 |
|---|---:|---:|---|---:|
| 0 → 24,576 | 24,576 | 1,536 | 开发构建 | 93.42 秒 |
| 24,576 → 98,304 | 73,728 | 3,072 | 优化构建，每次请求 192 个 | 256.28 秒 |
| 98,304 → 393,216 | 294,912 | 12,288 | 优化构建，最多三个请求并行，每次 1,024 个 | 97.47 秒 |
| 393,216 → 11,569,032 | 11,175,816 | 16,384 | 同一优化构建 | 4,598.34 秒 |
| 11,569,032 → 11,573,096 | 4,064 | 16,384 | 最终优化构建，重启并验证状态证明 | 5.43 秒 |

前四段共 747 条进度记录。逐条核对每次前进的数量与每轮上限、剩余数量中较小者一致，
并检查段间的起点哈希。高度 11,569,032 的终点与[预先固定的历史样本](../../../crates/neox/sdk/tests/fixtures/history.json)
一致，完整哈希为 `0x330873abb93254caccd5fbed10339fdf0d6b06dff47b05cd2226f5fd3cd553d1`。

第二至第四段分别约为每秒 288、3,026 和 2,430 个头。区间、对端、网络状况和写检查点频率都可能不同，
不能据此推断固定加速比。独立 ETH 的传输窗口与本地验证批次分离，后者仍最多 16 个头。
收到短响应时只补缺失区间，较晚高度的响应不能跳过缺口直接写入检查点。

## 从已验证的检查点恢复并查询状态

两网各自取查询时的 RPC 高度减 8 作为固定目标。先记录目标的区块哈希和状态根，
再复制已验证的检查点，在新目录恢复，使用 ETH 获取全部后继头。两个终点的哈希和状态根
均与先前记录一致。客户端用本地验证的状态根校验治理代理
`0x1212000000000000000000000000000000000001` 的账户和零号槽证明。

| 网络 | 固定高度 | 账户 nonce | 零号槽 | 区块哈希 |
|---|---:|---:|---:|---|
| 主网 | 8,572,364 | 0 | 1 | `0xfaa2e2fc3d08d47f85980de6686cb9220635af9c0acd93f7ea4166b344143baf` |
| T4 | 11,573,096 | 0 | 1 | `0x016f630438573670099769b52da90ee9f18fb3c248c001af3eec22a6dde7cd9d` |

合计连续验证 20,145,460 个后继头，不含两个创世头，检查点之间的所有头均经过本地验证。
这些是运行当时的固定高度。历史状态可能被公共 RPC 裁剪，复验旧证明时需要保留相应状态的节点。

## ETH 回环基准

[基准程序](../../../crates/neox/sdk/benches/history/eth.rs)使用同一条七验证人的合成链，
每个区块头包含五个 ECDSA 签名。先在本机与 ETH/69 对端握手并验证高度 1，再测量高度
2 到 3,073 的下载与验证。每组预热一次，轮换运行顺序，取后续五次的中位数。
所有运行均核对请求数与终点哈希
`0x66b153b3376fa8ef92832f506165c5a492dfaa0f320d159b19af738b6b286bc9`。

| 每次同步的后继数 | 请求数 | 无附加延迟 | 每次响应附加 100 ms |
|---|---:|---:|---:|
| 192，串行 | 16 | 492.98 ms | 2,140.39 ms |
| 1,024，串行 | 3 | 466.06 ms | 691.50 ms |
| 3,072，允许同时请求三批 | 3 | 465.54 ms | 566.62 ms |

在每次响应附加 100 ms 时，减少请求数量带来的改善最大。保持三次请求时，预取让中位数
再降低约 18%。无附加延迟时，两个三次请求配置的差距不足 1 ms。所有配置使用同一版本，
只改变每次调用的目标高度。测量期间机器还在运行公网同步和编译任务。

```powershell
. "$env:TEMP\neox-msvc-env.ps1"
$env:CARGO_PROFILE_BENCH_LTO = "false"
$env:RAYON_NUM_THREADS = "8"
cargo bench --locked -p neox-sdk --features discovery --bench history
```

## 复验

使用新的空目录。主网示例从记录的归档与 RPC 衔接段末端开始。生产环境需单独确认该锚点。
T4 示例从本地创世开始，使用当前构建和统一的每轮上限，省去中途的构建切换。
断线后使用原目录继续时省略两个锚点参数。

```powershell
. "$env:TEMP\neox-msvc-env.ps1"
$env:CARGO_PROFILE_RELEASE_LTO = "false"
$env:RAYON_NUM_THREADS = "8"
cargo build --locked --release -p neox-sdk --features cli,discovery --bin neox-light
if ($LASTEXITCODE) { throw "build failed" }
$exe = ".\target\release\neox-light.exe"
$hash = "0x526b4d1f380ff053ded109cf79138e4712ebb6e3bad8628eea025c2a2d2f87b4"
& $exe --chain mainnet --discover --anchor-height 8387250 --anchor-hash $hash --limit 14275 --to 8572006 --data-dir .\mainnet-check
if ($LASTEXITCODE) { throw "MainNet sync failed" }
& $exe --chain t4 --discover --limit 16384 --to 11569032 --data-dir .\t4-check
if ($LASTEXITCODE) { throw "T4 sync failed" }
$address = "0x1212000000000000000000000000000000000001"
$slot = "0x" + "0" * 64
& $exe --chain mainnet --discover --rpc https://mainnet-1.rpc.banelabs.org --limit 16384 --to 8572364 --data-dir .\mainnet-check --address $address --slot $slot
if ($LASTEXITCODE) { throw "MainNet proof failed" }
& $exe --chain t4 --discover --rpc https://neoxt4seed1.ngd.network --limit 16384 --to 11573096 --data-dir .\t4-check --address $address --slot $slot
if ($LASTEXITCODE) { throw "T4 proof failed" }
```

[稀疏对照记录](2026-12-12-ETH-CHECKPOINTS.txt)每行依次为网络、十进制高度、完整区块哈希和
状态根。检查点仅用于回归。以下示例通过指定的 RPC 重新比对，遇到缺失区块或不一致即退出。

```powershell
$ErrorActionPreference = "Stop"
$rpc = @{ mainnet = "https://mainnet-1.rpc.banelabs.org"; t4 = "https://neoxt4seed1.ngd.network" }
foreach ($row in Get-Content docs/neox/reports/2026-12-12-ETH-CHECKPOINTS.txt) {
    $network, $height, $hash, $root = $row.Split(" ")
    $params = @(("0x" + ([long]$height).ToString("x")), $false)
    $body = @{ jsonrpc = "2.0"; id = 1; method = "eth_getBlockByNumber"; params = $params }
    $reply = Invoke-RestMethod -Uri $rpc[$network] -Method Post -ContentType application/json -Body ($body | ConvertTo-Json -Compress) -TimeoutSec 20
    if ($reply.result.hash -cne $hash -or $reply.result.stateRoot -cne $root) {
        throw "RPC mismatch at $network $height"
    }
}
```
