# Neo X 提案与 blob 恢复验证

本次对照采用 [Neo X Geth 基线](../source-baseline.toml) 的 `bane-main` 提交
`3255f57de8526ce8560c602ed9c00fa7703b99df`。主网和 T4 的创世 JSON 已按 Git 对象原始字节比对，
两份文件均与该提交一致。测试使用构造的协议消息，未从公网上采集这些高度的实际区块。

## 跨客户端对照

| 网络 | 最后一个 V0 高度 | 首个 V1 高度 | 核对内容 |
|---|---:|---:|---|
| MainNet | 8,529,999 | 8,530,000 | 提案签名摘要、带签名的紧凑恢复消息 |
| T4 | 11,387,999 | 11,388,000 | 提案签名摘要、带签名的紧凑恢复消息 |

[Go 提案向量](../vectors/geth-exporter/dbft/neox_proposal_test.go) 使用同一笔构造的 blob 交易，
在对应网络上分别生成哈希列表和完整交易列表。Rust 测试
`geth_signed_blob_proposals_and_recovery_match_both_fork_boundaries` 从链配置判断格式，
独立构造交易根、签名和恢复消息。四个高度的八个摘要均匹配。

[Go blob 向量](../vectors/geth-exporter/beacon/neox_cached_blobs_test.go) 使用两个不同的 blob
和 256 条单元证明。Rust 测试 `cached_blobs_match_geth_packet_digests_across_pool_and_cache`
比较请求和响应的 RLP 摘要，并验证 KZG 证明。请求长 73 字节，响应长 274,814 字节，
均不含消息编号。两个导出器的文件头列出了在独立 Geth 工作目录中的运行方法。

## 恢复行为和开销

- Geth 的 `consensus/dbft/dbft.go` 按版本化哈希跟踪缺失 blob。
  Rust 在组装 V1 提案前按区块时间检查 blob 总量，重复哈希占用各自的区块配额，
  网络请求只查询一次，组装时按签名顺序还原每个位置。
- 磁盘存储使用已有的版本化哈希索引，避免为每个请求收集全部交易。索引可能被淘汰，
  或指向已清理的交易。未命中时仍可向对等节点请求。内存存储只遍历已存的 sidecar。
- 本地读取和网络 KZG 校验共享四个任务名额。同一请求至多启动一次校验。
  部分进展会更新缺失集合并注销旧请求。维护循环会复查等待中的提案，
  即使另一笔交易稍后才带来所需的 blob，也能继续校验。
- 无对等节点测试使用真实签名和 KZG 证明，特意留空区块头 extra 字段。
  测试断言恢复后进入区块头校验并返回 `InvalidExtra`，覆盖范围止于该步骤。

## 本地回归结果

| 检查范围 | 结果 |
|---|---|
| 8 个 Neo X 包及 `reth-transaction-pool` 的 `cargo test --locked` | 766 项通过，0 项失败，交易池的 2 项文档测试标记为忽略 |
| 同一组包的 stable Clippy，启用全部目标和特性，设置 `-D warnings` | 通过，Cargo 仍有既有清单警告和依赖未来兼容性提示 |
| 工作区 nightly rustfmt 和两个 Go 导出器的 gofmt | 通过 |
| Python 的 `test_neox*.py` 与 `test_baseline_docs.py` | 48 项协议工具测试和 5 项基线文档测试通过 |
| 固定提交的 Geth，设置 `CGO_ENABLED=0` | 2 项向量导出测试和 3 项原有测试通过 |

## 验证边界

上述结果覆盖报文、存储和提案恢复。完整候选版本仍需执行主网与 T4 历史回放、
跨客户端出块与 DKG 换轮、故障恢复和持续负载测试。未测量端到端吞吐量或延迟改善。
