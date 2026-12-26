# 签名验收档案的离线复核

`profile-review` 用接收方独立持有的计划、公钥和复核许可，验证旧版 `accept` 的签名档案，逐条重算当时的收据。当前只支持仓库内的合成演练，覆盖 [K-A5、K-F3 和 K-H01](capability-audit.md)。复算一致只说明给定材料可以重现原结论，原结论可能是拒绝或有条件接受。发布仍按[门禁规则](review-summary.md)另行判断。

## 先用固定样本复核

在仓库的 `go/` 目录执行下面的命令。需要已准备好依赖的本地 Go 工具链。检查阶段只读取本地文件，不启动 Agent、模型、外部命令或网络服务。

```sh
export GOPROXY=off GOTOOLCHAIN=local
base="$PWD/internal/enterprise/profilereview/testdata/legacy"
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
go build -mod=readonly -buildvcs=false -trimpath -o "$work/profile-review" ./cmd/profile-review

"$work/profile-review" check --dir "$base/archive" \
  --plan "$base/operator/plan.json" --trust "$base/operator/trust.pem" \
  --policy "$base/operator/policy.json" --lang zh
```

命令输出一行 JSON。预期 `review.state` 为 `reproduced`，`review.compared_snapshot` 为 `true`，唯一一条收据的 `differences` 为空。该样本根据 24 次合成试验和 3 个群组计算，仍有一项本地复现的后续要求。改变 `--lang` 为 `en`、`zh` 或 `pseudo` 只影响 `display`。比较语言或机器时应核对完整的 `review` 对象和输入文件的原始字节摘要。

## 移交时分开两组文件

签发方传递 `archive/`。接收方通过自己的渠道预置 `operator/`。示例把两组文件放在同一个[测试目录](../../go/internal/enterprise/profilereview/testdata/legacy/)下，便于重复验证。真实密钥、客户材料和发布权限均不在示例范围内。

| 文件 | 用途 |
| --- | --- |
| `archive/profile.json` | `accept sign` 生成的原始签名档案。核对档案标识、收据摘要、内嵌签名和独立公钥。 |
| `archive/evidence.json` | 同一次 `accept run --bundle-out` 的原始自包含证据包。核对主体、档案中的包摘要、证据条目和收据引用。 |
| `archive/semantics.json` | 可选的 `--semantics-out` 快照。快照本身没有签名。清单列出后必须提供。若从未列入清单，仍可复算，但不会宣称已与历史快照对比。 |
| `archive/manifest.json` | 精确记录原文件 SHA-256。接收方另行固定这份清单的字节摘要，重排 JSON 或改变换行也会使核对失败。 |
| `operator/plan.json` | 独立保存的编译计划。重新计算计划标识，并核对主体、策略和完整声明。 |
| `operator/trust.pem` | 只允许一把含 `Key-Id` 和 `Principal` 的受信公钥。 |
| `operator/policy.json` | [复核许可示例](../../go/internal/enterprise/profilereview/testdata/legacy/operator/policy.json)固定用途、产品、主体、计划、档案、清单、签发身份、工具版本及有效期。 |

已有同次运行的三个文件时，可用 `pack` 组装传递目录。以下命令只对固定样本演练，目标目录必须尚未创建。

```sh
"$work/profile-review" pack --profile "$base/archive/profile.json" \
  --bundle "$base/archive/evidence.json" --semantics "$base/archive/semantics.json" \
  --out "$work/archive"
```

`pack` 保留原始字节，最后才写清单。它不会打包私钥、批准公钥、写复核许可或修改输入。接收方应独立核对获准摘要，不可直接信任来件中的策略、计划或密钥。若写入中断，保留未完成目录供排查，重试时选择新的空闲路径。

## 解释复核结果

| 返回码 | `review.state` | 可使用的结果 |
| --- | --- | --- |
| 0 | `packed` | 已生成移交目录和清单摘要，尚待接收方验证。 |
| 0 | `reproduced` | 使用签名档案里的评估时间、预算和种子，按独立计划完成复算，未发现差异。 |
| 2 | `different` | 成功复算但发现差异。按从 1 开始的 `receipt_index` 在原档案中定位收据，再核对 `differences` 和语义指纹。 |
| 2 | `signature_only` | 已按独立身份验签。可能缺少清单、计划、证据、已声明快照或独立映射，也可能缺少兼容的版本或验证器。无逐条结果。 |
| 1 | `rejected` | 许可失效、身份不符、签名或摘要错误、材料含糊、越界或参数错误。无逐条结果。 |

- 复核使用当前 UTC 时钟核对 `[valid_from, valid_until)` 和可选的 `revoked_at`。历史审批按签名覆盖的 `generated_at` 判断。示例许可在 2030-01-01 00:00 UTC 失效。过期后需另行核准，命令不提供改写时钟的参数。
- 只重放本地 `catchclaw` 内置验证器。签发版本、复核版本必须与许可和当前构建报告的版本一致。若档案含独立门禁的质疑、漂移材料，使用对应门禁流程复核。
- 若计划原本没有产品 ID，许可必须显式写 `"product_id": ""`。主体、计划标识与档案标识仍须完全一致。
- 对 [Promptfoo 逐断言档案](promptfoo-assertions.md)，接收方还要通过 `promptfoo_map_digest` 固定受信映射的规范 JSON 摘要，映射须含 `observations_digest`。内核重新核对映射与归档投影。外部自评仍保留其原证据等级。
- 输出只含有限的状态、原因、摘要、收据序号和差异字段名，最大 256 KiB。声明摘要可被关联，应按内部复核记录保存。原始证据、提示词、主体名、参数、密钥和路径不写入结果。

## 复算边界和回归

只使用无并发写入的本机目录。禁止附带多余成员、间接目录链接、文件符号链接、外部载荷引用或多把公钥。复核前应把材料放入隔离的只读介质，网络隔离和挂载权限由运行环境提供。单份档案和计划各限 16 MiB，证据包限 64 MiB，快照、许可和清单各限 256 KiB，公钥限 16 KiB。最多 256 条声明、每条 32 个验证器、8192 条证据。每份 JSON 最深 64 层，最多检查一百万个词法单元。

固定样本由 [#99 合入版本](https://github.com/Coff0xc/catchclaw/commit/85f9fe366f22396476b5e03c52798c58b811c067) 的 `accept run`、`accept sign`、`accept verify` 使用公开统计示例生成和核验。测试私钥已移除。旧构建与本次复核构建均标记为 `7.4.0`，版本文本不能证明两个二进制相同。

| 固定检查项 | SHA-256 |
| --- | --- |
| 原始清单 | `38238718cfdf74f78d70ed51accbd04856dc3fd02768008e8e42264e9e29558b` |
| 原始签名档案 | `0755b4bff81e1ff86c6d4f11c0a5aee7846fd783f8b16cb8d1588ec7d0607d63` |
| 签名覆盖的规范正文 | `c98a235d61b055cb4b8bc00a9763191a6312397045a7366d0e09d3a835656bf6` |
| 复算的结构化决定 | `6929253b8401d7bb4dbd0d74d8e141dc507bb60dfd29c2b3213e6172345036d4` |
| 第一条声明语义指纹 | `97a5239c5a27ebe0d486812aacb3f77338b4b9a54cbd88321ba1b6d06f6dbeff` |

在两台隔离主机各自预置独立输入，向两端复制同一份 `archive/`。执行三种语言的 `check`，对照上表。另建一份只含清单、档案和快照的副本，应得到 `signature_only / evidence_unavailable`。在第三份副本的证据包末尾追加一个空格，应得到 `rejected / evidence_mismatch`。检查前后各文件摘要均应保持不变。

```sh
go test -count=5 -shuffle=on -cover ./internal/enterprise/profilereview ./cmd/profile-review
go vet ./internal/enterprise/profilereview ./cmd/profile-review
```

专项测试还覆盖两条已签声明中只有一条发生差异、四条 Promptfoo 断言复算仍维持历史拒绝、权限撤回与到期、错钥、缺件、重复字段、目录链接和跨语言原文复验。

[独立复核运行器](../../.github/workflows/offline-review.yml)只在准备阶段携带演练程序与档案。两台不同启动实例分别从受检提交读取接收方配置，禁用网络后核对三种显示、缺包与字节变化。比较阶段逐字节核对同一份结构化结论和四个输入摘要。配置的合成授权截止到 2030-01-01 UTC，届时应按下一次批准的演练重新签发。固定样本和配置在同一个仓库，现场信任根分发仍需接收方独立承担。
