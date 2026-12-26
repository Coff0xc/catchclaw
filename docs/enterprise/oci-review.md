# 按摘要离线复核 OCI 附件 · Verify OCI review artifacts by digest

[K-F5 · #205](https://github.com/Coff0xc/catchclaw/issues/205) 为 `profile-review` 添加两个只读入口。测试中的 `current` 标签先指向制品 A，再改指制品 B。两份原件仍分别按不可变摘要核验，同一主体的另一份最小摘要仍只能核对交付。

Two read-only operations on `profile-review` handle an isolated, synthetic OCI image layout. The fixture moves one tag from A to B. Each approved original remains independently reproducible by digest. A separate reduced attachment on the same subject stays at delivery verification only.

## 本机复现 · Reproduce locally

在仓库 `go/` 目录执行。依赖与 Go 工具链需已缓存在本机。测试在独立临时目录创建合成签名材料、接收方许可、两份主体与多个附件。签名私钥仅在测试进程内存中使用。实际子进程与独立 CLI 对照并比较操作前后的文件指纹。

Run from `go/` with the Go toolchain and dependencies already cached. The tests build disposable local layouts, synthetic signed profiles and test-only receiver approvals. Signing secrets remain in memory. The native test launches both CLIs and compares file digests before and after the reads.

```sh
export GOTOOLCHAIN=local GOPROXY=off
go test -mod=readonly -buildvcs=false -tags reviewintegration -count=1 -v \
  -run '^(TestNativeOCIReview|TestOCI.*)$' ./cmd/profile-review
go test -mod=readonly -buildvcs=false -tags reviewintegration -count=3 -shuffle=on \
  ./internal/enterprise/reviewoci ./internal/enterprise/disclosure \
  ./internal/enterprise/profilereview ./cmd/profile-review ./cmd/review-copy
```

[真实命令与恢复测试](../../go/cmd/profile-review/oci_native_test.go) · [合成布局与反例](../../go/cmd/profile-review/oci_test.go) · [描述符与范围测试](../../go/internal/enterprise/reviewoci/layout_test.go)

## 所需材料与授权 · Required material and authority

1. 在布局之外保管[获准交付副本](review-copy.md)、独立披露许可、接收方资料和主体摘要。完整原件必须同区交付，并需独立来源记录、原计划、公钥与[原件复核许可](profile-review.md)。跨区最小摘要只能核对交付，不得提供原件资料。
2. 由接收方通过独立流程批准主体与复核附件的确切关联、交付副本摘要、披露许可摘要及授权时段。标签、附件内的 `subject`、文件位置或供应方自报信息都没有授权效力。请将接收方配置放在受控目录。命令不会签发或更新许可。
3. 启动方须独立保证本机操作员身份、操作系统权限、保存区域、可信时钟及输入目录隔离。示例只覆盖合成材料。原件复算不会确认供应商、镜像安全性或发布资格。

Keep the approved [review copy](review-copy.md), grant, recipient configuration and expected subject digest outside the layout. An original also requires a same-region handoff, origin record and the independently managed [profile-review](profile-review.md) policy, plan and public key. Cross-region summaries permit delivery checks only. The receiver must separately approve the exact subject, attachment, grant digest, copy digest and validity window. The application cannot issue that approval. A tag or an OCI subject reference cannot identify a supplier or authorize access.

The operator controls identity, local permissions, approved region, clock and file isolation. These synthetic tests establish neither supplier identity nor production deployment approval.

## 第一步，生成候选清单 · Propose a manifest

以下 Bash 示例假定接收方已指定 `layout`、`copy`、`receiver` 和独立取得的 `subject`，最后一个值是带 `sha256:` 前缀的小写摘要。最小摘要省略两项原件参数，改用相应的接收方与许可。

In this Bash example, the receiver supplies the local layout, authorized copy directory, control directory and independently obtained lowercase `sha256:` subject digest. For a summary, omit both original-only arguments and use its separately approved grant and recipient.

```bash
set -eu
work=$(mktemp -d)
go build -mod=readonly -buildvcs=false -trimpath -o "$work/profile-review" ./cmd/profile-review
args=(--layout "$layout" --subject "$subject" --grant "$receiver/grant.json"
      --recipient "$receiver/recipient.json" --operator "$receiver/operator"
      --origin "$receiver/origin.json")
status=0
"$work/profile-review" plan-oci "${args[@]}" --dir "$copy" --lang zh \
  > "$work/proposal.json" || status=$?
test "$status" -eq 2
```

该命令验证受控副本和主体，输出 `oci_review.state=proposed`。候选文件含可关联摘要，须在授权区域内保管。`oci_review.proposal.manifest_bytes` 是精确的 JSON 字符串值。测试构建器解码一次，使用 UTF-8 原字节，不追加换行，不改排版。空配置的实际内容为两个字节 `{}`。层内容直接使用核准副本各文件的原字节。

The proposal contains sensitive linkage digests. Keep it in the approved region. Its `manifest_bytes` value is the exact UTF-8 manifest after JSON string decoding. Do not reformat it or append a newline. The test fixture places the two-byte empty configuration `{}`, the exact approved file bytes and the manifest in the disposable store. The command itself does not attach, upload or change a blob. No production registry connection is involved.

## 第二步，独立批准后复核 · Verify after independent approval

接收方须从受控来源独立核对 `proposal.pair` 的每个字段。不要把程序输出直接当作许可。外部批准文件的固定字段如下。

Independently verify the proposed pair before approval. The receiver's externally provisioned binding has these fields.

| 字段 · Field | 接收方约束 · Receiver requirement |
| --- | --- |
| `schema`, `mode`, `status` | `catchclaw.oci-review-binding/v1`, `synthetic`, `approved` |
| `pair.subject`, `pair.artifact` | 两份独立固定的对象。Both contain exact `mediaType`, `digest` and byte `size` for their respective manifests. |
| `pair.artifactType` | `application/vnd.catchclaw.review-copy.original.v1` 或 `application/vnd.catchclaw.review-copy.summary.v1` |
| `pair.grant_digest` | 已批准披露许可的规范化 JSON 摘要。Canonical digest of the complete approved copy grant. |
| `pair.copy_digest` | 与 `review-copy` 许可的 `expected_digest` 一致。Must match the approved copy digest. |
| `valid_from`, `valid_until`, 可选 `revoked_at` | 使用 RFC 3339，起点包含，终点不含，整个时段不得越过披露许可。Use a half-open interval contained in the disclosure grant. |

接收方独立提供 `artifact` 和 `binding.json`。两个摘要和许可必须同时匹配。命令没有标签选择、任意文件名、下载、解压或输出目录参数。

Supply both the approved artifact digest and the independent binding. The command accepts no tag selector, download, extraction or output directory option.

```bash
status=0
"$work/profile-review" check-oci "${args[@]}" --artifact "$artifact" \
  --binding "$receiver/binding.json" --lang en || status=$?
printf 'exit %s\n' "$status"
```

| 退出码 · Exit | 状态 · State | 上限 · Ceiling |
| --- | --- | --- |
| 0 | `reproduced` | 历史复算一致。The historical decision was reproduced, including a historical rejection. |
| 2 | `different` | 有效签名下的复算差异。Inspect the historical divergence in the approved region. |
| 2 | `delivery_only` | 只核对最小摘要的交付。No independent replay is possible from the reduced copy. |
| 2 | `proposed` | 仅候选清单，仍需批准。Proposal only. |
| 1 | `rejected` | 缺件、错绑、篡改、越权或不支持的输入。Stop and obtain complete authorized inputs. |

原件未满足完整复核条件时，不会用旧缓存或低等级替代。单独的 `profile-review check` 在缺少部分原始材料时可能只能验签。受披露许可约束的原件必须完整，OCI 入口会拒绝不完整副本。

An incomplete original cannot satisfy an exact copy grant. The standalone profile checker may report signature-only when material is missing. The OCI retrieval path rejects the incomplete delivery without borrowing missing files or upgrading a reduced copy.

## 兼容边界 · Supported layout profile

使用 OCI Image Specification 1.1.1 的[布局](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-layout.md)、[索引](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-index.md)、[清单](https://github.com/opencontainers/image-spec/blob/v1.1.1/manifest.md)和[描述符](https://github.com/opencontainers/image-spec/blob/v1.1.1/descriptor.md)规则。版本资料另经 Context7 `/opencontainers/image-spec` 的 `1.1.1` 索引核对。这里是受限的合成复核格式。通用 OCI 客户端仍可能支持更多类型。

- `oci-layout` 中的 `imageLayoutVersion` 固定为 `1.0.0`。根 `index.json` 使用版本 2，最多 1 MiB 和 1,024 个条目。主体与附件各有且仅有一条匹配的镜像清单描述符。可移动的 `org.opencontainers.image.ref.name` 注解只作标签，其他无关媒体类型不参与选择。
- 两份清单各不超过 256 KiB。主体为单一镜像清单，配置最多 4 MiB，最多 32 个本机层且总计不超过 64 MiB。仅验证选定描述符和原始内容字节，不解压、不启动镜像、不验证镜像可运行性。
- 附件使用 `application/vnd.oci.empty.v1+json` 空配置、匹配的 `subject` 和固定顺序的 `layers`。层媒体类型为 `application/vnd.catchclaw.review-copy.<name>.v1+json`。原件依次为 `manifest`、`profile`、`evidence`，按原清单再附 `semantics`。摘要仅含 `summary`。对应上限为 64 KiB、16 MiB、64 MiB、256 KiB 和 64 KiB。
- 先检查字节数，再核对 `blobs/sha256/<64位小写十六进制>` 下的原始字节。拒绝外部 URL、内联替代内容、路径注解、链接和额外层。可信控制文件位于本地同卷、布局与交付副本之外。取件在内存中完成，没有临时解包目录。复核结束前再次检查许可。
- The supported subset uses OCI Image Specification 1.1.1 and layout version 1.0.0. Each selected digest must identify exactly one image manifest in the version 2 root index. Tags never select a result. The index limit is 1 MiB or 1,024 entries. Each manifest is capped at 256 KiB. Subject images allow a 4 MiB configuration and up to 32 local layers totaling 64 MiB. Image execution and extraction are outside scope.
- Attachments require the specified empty configuration, the exact subject descriptor and ordered raw JSON layers. Original layers use `manifest`, `profile`, `evidence` and, where declared, `semantics`. A summary contains only `summary`. Their respective limits are 64 KiB, 16 MiB, 64 MiB, 256 KiB and 64 KiB. Only the fixed media types above are used.
- Size is checked before digest verification. Only local lowercase SHA-256 blob names are opened. URLs, inline alternative content, path annotations, indirect links and extra layers are rejected. Keep controls outside both data directories on the same local volume. Retrieval stays in memory. The verifier rechecks the grants before returning.

## 回退与现场验证 · Rollback and live validation

停止使用两个新增入口即可回退。保留原目录，使用 `review-copy check` 复核原交付，或对获准原件运行原有 `profile-review check`。恢复某个缺件时，必须恢复与获准摘要完全相同的字节。不能改用标签当前指向的内容。

To roll back, use the unchanged `review-copy check` or `profile-review check` command with the original authorized directory. Restore missing blobs only from bytes matching the approved digests. Never substitute the current tag target.

本次未访问真实登记库。远程附件发现、标签更新可见性、跨区域复制、保留与垃圾回收、供应方身份、权限回收传播和实际客户验收需要另行授权验证。All evidence here comes from local synthetic layouts. Remote referrer discovery, tag-update visibility, replication, retention, garbage collection, supplier identity, revocation propagation and customer acceptance require separately approved live tests.
