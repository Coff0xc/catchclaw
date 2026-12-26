# 分级交付签名复核材料

`review-copy` 为[合成签名档案](profile-review.md)创建本机副本。源端必须先用独立计划、公钥和许可完成复核。接收端的能力取决于获准材料。以下命令不发送文件、不连接外部平台、不签发许可，也不认证现实中的接收人。

| 独立许可 | 交付内容 | 接收方能够核对什么 |
| --- | --- | --- |
| 同租户、同区域的 `original` | 清单、已签档案、证据包和原清单声明的语义快照，逐字节保留 | 另行持有复核输入后可独立验签、复算和定位差异 |
| 同租户的 `summary`，可跨区 | 只有 `summary.json`，含范围引用、源端差异标记、收据序号和复算限制 | 只能比对获准交付内容，检查成功也返回 `2 / delivery_only` |
| 跨区原文、不同租户或不匹配的材料 | 拒绝 | 无交付结果 |

## 运行两个合成演练

在 `go/` 下使用已有的本地 Go 工具链和依赖缓存。示例使用 [#99 固定旧档案](../../go/internal/enterprise/profilereview/testdata/legacy/)和[独立合成配置](../../go/internal/enterprise/disclosure/testdata/)。示例许可于 2029-01-01 00:00 UTC 失效。

```sh
export GOPROXY=off GOTOOLCHAIN=local
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
base="$PWD/internal/enterprise/profilereview/testdata/legacy"
rules="$PWD/internal/enterprise/disclosure/testdata"
go build -mod=readonly -buildvcs=false -trimpath -o "$work/review-copy" ./cmd/review-copy
```

先计算跨区摘要的候选值。这个步骤只有一个输出摘要，不写候选文件和许可。审批方可在受保护的源端独立执行同一命令，审核范围与目标后，把结果中的 `copy_digest` 固定在独立许可的 `expected_digest` 中。演练直接使用预置的固定许可。

```sh
"$work/review-copy" prepare --archive "$base/archive" --operator "$base/operator" \
  --origin "$rules/origin.json" --scope "$rules/scope-summary.json" \
  --recipient "$rules/recipient-summary.json" --lang zh

"$work/review-copy" create --archive "$base/archive" --operator "$base/operator" \
  --origin "$rules/origin.json" --grant "$rules/grant-summary.json" \
  --recipient "$rules/recipient-summary.json" --out "$work/summary"

status=0
"$work/review-copy" check --dir "$work/summary" --grant "$rules/grant-summary.json" \
  --recipient "$rules/recipient-summary.json" --lang zh || status=$?
test "$status" -eq 2
```

同区原件使用单独的接收配置和许可。下列检查重新读取原件，并使用接收方独立持有的复核输入。对本样本应返回 `0 / reproduced`。

```sh
"$work/review-copy" create --archive "$base/archive" --operator "$base/operator" \
  --origin "$rules/origin.json" --grant "$rules/grant-original.json" \
  --recipient "$rules/recipient-original.json" --out "$work/original"

"$work/review-copy" check --dir "$work/original" --operator "$base/operator" \
  --origin "$rules/origin.json" --grant "$rules/grant-original.json" \
  --recipient "$rules/recipient-original.json" --lang zh
```

两个固定的 `copy_digest` 可供独立核对。切换 `en`、`zh`、`pseudo` 时应保持原值。

| 已核准的合成副本 | SHA-256 |
| --- | --- |
| [同区原件](../../go/internal/enterprise/disclosure/testdata/grant-original.json) | `4738f2a96eb893897748fe5b393a2b25992e41894aedbde15396c0f7067d3091` |
| [跨区最小摘要](../../go/internal/enterprise/disclosure/testdata/grant-summary.json) | `81a41043cf6fe782543ce92913404493797c6fd3ae89a61daa97f81b31e6bac5` |

## 许可由谁固定

- 管理方在原件目录外登记 `origin.json`，固定存放租户、区域、复核用途、源端策略摘要和原清单字节摘要。旧签名档案自身没有存放区域。篡改申请中的区域无法替换这份登记。
- 目标配置固定接收方标识、租户、区域、用途和唯一材料等级。核对该配置只验证授权范围。实际身份认证、文件存放地、交付路径和签收回执由外部系统负责。
- 申请 `scope-*.json` 固定上述范围、允许的字段集合和 `[valid_from, valid_until)` 窗口。申请期限必须在复核许可之内。原文清单列出的成员不能删除。摘要字段列表按固定顺序逐项核对。
- 许可 `grant-*.json` 必须来自预置的受信审批渠道。它包含 `approved` 状态、完整 `scope`、`expected_digest` 和可选的 `revoked_at`。创建前与检查时均核对当前许可。程序没有批准、提级、更改区域或回拨时钟的开关。
- 独立配置是本机信任边界。保护其分发、更新和访问权限。可以重写全部审批配置的人能够替换授权，文件摘要本身不能阻止这种情况。示例不提供密钥托管、身份认证、自动销毁或实际跨区传输。

**摘要计算。** 接收方配置和源策略使用 `evidence.HashValue` 计算规范 JSON 摘要，原件清单和输出文件使用 `evidence.HashBytes` 逐字节计算。
`archive_reference` 为 `HashValue(scope)`，其中包含原件清单、源策略和接收方三个独立摘要。最终 `copy_digest` 为 `HashValue({"scope_digest": archive_reference, "files": {文件名: 文件字节摘要}})`。许可状态、批准后的 `expected_digest` 和显示语言不参与计算，因此可在批准前独立计算固定值。

## 摘要的复核上限

摘要从空结构按白名单生成，不复制原始声明、主体、租户、区域、接收人、路径、提示词、个人字段、凭据、签名或可控文案。`source_difference` 只表示源端是否观察到差异。值为 `false` 时，原始发布决定仍可能是拒绝。序号、条目数、差异标记和摘要仍可能关联记录，应继续按内部材料保护。

| `replay_limits` 项 | 接收端缺失的材料 |
| --- | --- |
| `verify_signature` | 已签档案和独立公钥 |
| `verify_evidence` | 已签档案和原始证据包 |
| `replay_claims` | 受信计划与证据包 |
| `replay_decision` | 已签档案、计划与证据包 |
| `compare_semantics` | 历史语义快照和独立重算的声明结果 |

控制台只返回一行有界 JSON。`result` 用于自动核对，`display` 可选 `en`、`zh` 或 `pseudo`。返回码 0 表示候选摘要已算出、获准副本已写入或完整复算一致，需结合 `result.state` 判断。返回码 2 与 `delivery_only` 一起表示只确认摘要交付，与 `different` 一起表示独立重算发现差异。返回码 1 表示拒绝或执行失败。

使用本机受保护、无并发写入的目录。程序只在全部检查通过后创建新目录，写后核对内容，最后写原件清单。写入失败会清理本次创建的成员。若返回 `cleanup_failed` 或遇到异常断电，请隔离未完成的目录，按当地流程核对和清理，勿当作交付成功。命令不创建原件暂存副本，摘要模式只写获准的单个文件。

```sh
go test -shuffle=on -count=3 -cover ./internal/enterprise/disclosure ./cmd/review-copy
go vet ./internal/enterprise/disclosure ./cmd/review-copy
```
