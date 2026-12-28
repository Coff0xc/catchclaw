# 本机 Kubernetes 与 Docker 资产接入 / Local Kubernetes and Docker asset catalogs

CatchClaw 可从客户已批准的 Kubernetes DeploymentList 与 Docker 容器 inspect JSON 导出生成运行时资产证据。输入、任务登记和来源策略相互独立。该适配器读取本机普通文件，输出可由现有运行时接收端验证的 `catchclaw.ai-asset-inventory-export/v1`。

CatchClaw can generate runtime asset evidence from approved Kubernetes DeploymentList and Docker container-inspect JSON exports. The native input, operator manifest and source policy are separate. The adapter reads ordinary local files and produces `catchclaw.ai-asset-inventory-export/v1`, accepted by the existing runtime receiver.

## 快速演练 / Quick start

从仓库根目录执行，示例为完全合成的本机导出，登记有效期至 2031-01-01 00:00 UTC。Run from the repository root using the fully synthetic local exports. Their registrations expire at 00:00 UTC on 2031-01-01.

```sh
go -C go run -mod=readonly ./cmd/catchclaw-runtime-connector --asset-catalog --policy internal/enterprise/runtimeconnector/testdata/asset-catalog/policy.json --registration internal/enterprise/runtimeconnector/testdata/asset-catalog/kubernetes-registration.json --input internal/enterprise/runtimeconnector/testdata/asset-catalog/kubernetes.json --output catalog-k8s.json
go -C go run -mod=readonly ./cmd/catchclaw-runtime-connector --asset-catalog --policy internal/enterprise/runtimeconnector/testdata/asset-catalog/policy.json --registration internal/enterprise/runtimeconnector/testdata/asset-catalog/docker-registration.json --input internal/enterprise/runtimeconnector/testdata/asset-catalog/docker.json --output catalog-docker.json
```

两条命令分别生成 `go/catalog-k8s.json` 和 `go/catalog-docker.json`，仅输出计数。再次执行时选择尚不存在的输出文件。Both commands write a new minimized report and print counts. Choose a new filename for each repeat invocation.

```json
{"assets":2,"unknown_kind":1}
```

[本机策略 / Policy](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/policy.json) · [Kubernetes 登记 / Registration](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/kubernetes-registration.json) · [Kubernetes 导出 / Export](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/kubernetes.json) · [Docker 登记 / Registration](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/docker-registration.json) · [Docker 导出 / Export](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/docker.json)

## 运营方登记 / Operator registration

1. 运营方独立从获准的数据导出流程取得原始 Kubernetes 或 Docker JSON，并保管原件。客户须批准对应集群、命名空间或 Docker 引擎、范围、可用时间及数据驻留。限定每份 JSON 至 1 MiB 和 1024 个工作负载。
2. 在本机运行时策略 `feed.policy` 登记 `catchclaw.ai-asset-inventory-export/v1` 来源。来源必须使用独立不透明 `authority_ref`，并明确所属租户、区域、环境及连接器。
3. 为本次原件建立独立的 `catchclaw.asset-catalog-registration/v1` 清单。填写同一个 `source`、`target_ref`（自有集群或引擎的不透明标识）、`format`、`export_digest`（精确原始字节的 `sha256:<64位小写十六进制>`）、`source_revision`、授权期限、采集窗口和 `revoked` 布尔值。`target_ref` 只用于本地身份绑定。运营方从可信资产记录核对每个 `uid`、`name` 及 `proof_ref`；对于已独立确认的工作负载可进一步填写 `kind`、`classification`、`owner_ref` 和 `version`。
4. 清单必须覆盖输入中的全部工作负载，包含不具备 AI 证据的普通服务；默认类型和声明均为 `unknown`。新增、删除、替换、重复或改名的工作负载须重新核对登记。原始导出或登记变化时保留前一份证明，版本变化用新 `source_revision`。
5. 指定授权工作目录内的相对路径运行连接器。程序拒绝 URL、父目录、绝对路径、符号链接和已存在的输出文件。只有完整有效批次才生成文件。

1. Obtain the native export through the operator's already approved collection workflow and retain it privately. Scope authorization to the actual cluster, namespace or Docker engine, validity and residency. Limit each JSON document to 1 MiB and 1,024 workloads.
2. Register the `catchclaw.ai-asset-inventory-export/v1` source in the local runtime `feed.policy`. Set an independent opaque `authority_ref` and the tenant, region, environment and connector.
3. Create a separate `catchclaw.asset-catalog-registration/v1` manifest for the exact export. Set the same `source`, an opaque cluster/engine `target_ref`, `format`, `export_digest` (`sha256:<64 lowercase hexadecimal characters>` of the exact native bytes), `source_revision`, authorization window, collection window and explicit `revoked` boolean. `target_ref` is a local identity component. Verify every `uid`, `name` and `proof_ref` against trusted asset records. Where independently established, also fill `kind`, `classification`, `owner_ref` and `version`.
4. Include all workloads in this export, including ordinary services without AI evidence. Unspecified kinds and declarations remain `unknown`. Newly present, removed, substituted, renamed or repeated identities require operator reconciliation. Retain prior proof and advance `source_revision` when recorded state changes.
5. Run with relative paths inside the authorized working directory. URLs, parent traversal, absolute paths, symbolic links and existing output paths are refused. Only a fully valid batch yields an output file.

可在本机计算原件 SHA-256 并与独立登记核对。不要将原始导出内容、原始密钥或网络地址放到工单。On the local host compute the exact input SHA-256 and check it against the independent manifest. Keep raw exports, secrets and network addresses out of tracking tickets.

## 来源契约 / Source contracts

| Profile | Native document and independent requirements |
| --- | --- |
| `kubernetes_deployment_list` | Kubernetes `apps/v1` `DeploymentList` object; explicitly registered `namespace`, `list_resource_version`, exact workload `metadata.uid` and `metadata.name`; list continuation empty, remaining count absent or zero; each deployment has `resourceVersion` and creation time. |
| `docker_container_inspect` | Docker container inspect JSON array, exact full lowercase 64-hex `Id`, `Name` with leading slash, `Created`, known `State.Status`. All container IDs/names must match the operator manifest for one registered engine. |

Docker 登记可选地在各容器 `bindings` 项填写 `expected_digest`，其值为标准小写 `sha256:<64位十六进制>` 镜像内容 ID。若填写，适配器只核对该容器原生顶层 `Image`，缺失、别名、非法或不一致的 ID 均拒收整批。`Config.Image` 中的标签或地址不用于核对。未填写 pin 的 v1 登记兼容原有行为。内容 ID、登记 pin 和原始地址均保留在本机；输出的 `version` 仍来自独立运营方登记。

Docker container bindings may optionally include `expected_digest`, the canonical lowercase `sha256:<64 hex>` image content ID. A pin requires an exact matching native top-level `Image`; missing, aliased, malformed or conflicting IDs withhold the entire batch. `Config.Image` can contain a tag or address and is excluded from matching. Unpinned v1 registrations retain their old behavior. The image ID, pin and native addresses remain local. The export's `version` still comes from the independent operator registration. This comparison establishes the approved export's image ID, while actual running image, signer and inventory coverage require independent evidence.

Kubernetes 列表项可有或省略自身 `apiVersion` 和 `kind`；存在时必须是 `apps/v1`、`Deployment`。非空继续令牌、剩余记录、错命名空间或列表版本、任何漏项和新增项都拒收。原始 `resourceVersion` 不作为业务发布版本。Docker 的容器退出及 Kubernetes 缩容到零不等同于退役；删除进行中、`dead`、`removing` 仍返回对象但生命周期为 `unknown`。其他已存在工作负载标记 `active`，只描述资产对象仍存在。真实退役需独立目录观察证据。

Kubernetes list items may omit their own `apiVersion` and `kind`; if supplied, these must be `apps/v1` and `Deployment`. Continuation, remaining items, mismatched namespace/list revision, missing or new identities withhold the batch. The native `resourceVersion` is not a software release. An exited Docker container or scaled-to-zero deployment is still an existing object. Pending deletion, `dead` and `removing` yield `unknown` lifecycle. Other present workloads yield `active`, meaning the asset object was observed to exist. Actual retirement needs a separate inventory observation.

参考官方原生结构。See the native format documentation. [Kubernetes Deployment API](https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/deployment-v1/) · [Kubernetes ListMeta](https://kubernetes.io/docs/reference/kubernetes-api/definitions/list-meta-v1-meta/) · [Docker container inspect](https://docs.docker.com/reference/cli/docker/container/inspect/) · [Docker inspect JSON output](https://docs.docker.com/reference/cli/docker/inspect/)

## 结果与交付 / Result and delivery

连接器使用格式、登记目标、命名空间（Kubernetes）及原生 UID 计算不透明 `native_id`，同一 UID 在不同登记目标保持独立。原始名称、标签、注解、容器镜像地址、软件配置、环境、参数、IP、凭据、原件摘要和本机证明引用均不进入结果或批次摘要。版本与类型只能使用获准登记中的声明。导出原件只读，批次标识只依据经过最小披露的内容计算。独立回核所需原件及 `proof_ref` 由运营方受控保留。

The connector hashes the format, registered target, namespace (Kubernetes) and native UID into an opaque `native_id`. The same UID at another registered target remains distinct. Native names, labels, annotations, image addresses, configuration, environment, arguments, IPs, credentials, native export digest and local proof references are excluded from report content and batch identity. Version and kind come from the approved registration. The original remains read-only. Keep the original and `proof_ref` privately for independent recheck.

结果沿用 [资产目录契约](live-asset-contract.md) 的 `reported` 信任及类型分类规则。采集结束时间为观察时点，接收端记录实际获知时间。字段中 `active` 仅表示对象存在，不能推断业务正在运行、权限有效、网络暴露或资产归属实际无误。

The result uses the [asset inventory contract](live-asset-contract.md) with `reported` trust and its classification rules. The trusted collection end is the observation time, while the receiver sets receipt time. `active` establishes the reported object presence only. Real process execution, permissions, external exposure and ownership require separate evidence.

在已启动并独立授权来源的本机 [Runtime Service](runtime-service.md) 上，使用对应来源凭据、代次和顺序序号向 `/v1/runtime/batches` 提交结果。首次接收 201，同序原样重投 200；只在确认收到后推进序号。示例 PowerShell 命令使用固定本机接收端，凭据文件由运营方事先提供。

On a running [Runtime Service](runtime-service.md) with an independently authorized source, submit the projected file to `/v1/runtime/batches` using that source's credential, generation and sequence. Expect 201 for first receipt and 200 for exact replay. Advance only after acknowledgement. This PowerShell example uses a fixed local receiver and an operator-provisioned token file. Replace the sample source settings and local credential path with the independently registered values.

```powershell
$secret = (Get-Content -Raw -LiteralPath '.\credentials\k8s-inventory.token').Trim()
$producer = @{
    'X-CatchClaw-Source' = 'k8s-inventory'
    'X-CatchClaw-Generation' = '1'
    'X-CatchClaw-Sequence' = '1'
    'Authorization' = 'Bearer ' + $secret
}
try {
    Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8080/v1/runtime/batches' `
        -Headers $producer -ContentType 'application/json' -InFile '.\go\catalog-k8s.json' `
        -NoProxy -MaximumRedirection 0 | Select-Object code, sequence, received_at
} finally {
    Remove-Variable -Name secret,producer -ErrorAction SilentlyContinue
}
```

## 拒收及实测 / Rejection and verification

| Code | Meaning |
| --- | --- |
| `invalid_registration`, `registration_inactive`, `source_not_authorized`, `invalid_binding` | Independent manifest, activation, scope or proof rejected |
| `asset_catalog_digest_mismatch` | Native bytes differ from the approved export |
| `asset_catalog_version_mismatch` | A pinned Docker image ID is missing, malformed, aliased or conflicts with its independent registration |
| `invalid_asset_catalog`, `asset_catalog_scope_mismatch` | Native source shape/metadata or target scope differs |
| `asset_catalog_incomplete`, `asset_catalog_binding_mismatch` | Truncated or paginated input, missing/new object, wrong UID/name or duplicate |
| `asset_catalog_time_invalid`, `document_limit_exceeded` | Creation/deletion timestamp or byte limit invalid |
| `runtime_projection_rejected` | Projected document did not pass the existing runtime intake contract |

```sh
go -C go test -mod=readonly -count=1 -shuffle=on ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
go -C go vet ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
```

实际合成测试覆盖两种原生格式、独立绑定、错 UID/命名空间、截断和分页、缺证和撤权、敏感字段隔离、顺序与原始私密字段变化后投影一致、目标隔离和版本变化，还通过独立来源凭据访问本机 HTTP 接收端核验首次接收及幂等重投。此次为原生本机文件接入。实际客户环境的持续收集、平台授权、完整性和资产用途证据仍需在获准环境验证。

Synthetic tests cover both native formats, independent bindings, wrong UID/namespace, truncation and pagination, missing proof, withdrawal, data minimization, output stability under reordered and changed private fields, target isolation and version changes. A loopback HTTP receiver also verifies first intake and exact replay under separate producer credentials. This is native local-file intake. Continuous collection, platform authorization, inventory completeness and usage evidence still require verification in the approved field environment.
