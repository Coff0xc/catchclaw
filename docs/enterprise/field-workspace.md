# 自主管理的现场工作区 / Self-managed field workspace

[发行套件 / Distribution](suite-release.md) · [实时服务 / Service](runtime-service.md) · [接入契约 / Intake](live-feed.md) · [实时资产中心 / Live assets](runtime-assets.md)

这个入口适合个人开发者、研究人员与企业操作员接入自己明确获准处理的 Agent 导出。每个工作区绑定一个租户与区域，操作员登记允许的来源、范围、用途、当前授权窗口和消费者权限。供应方与核对方使用各自的凭据。登记文件中的授权引用应能在组织内指向独立保存的真实审批。

The workflow is available to developers, researchers and enterprise operators handling exports they are authorized to process. One workspace binds one tenant and region. The operator registers the exact producers, scopes, authority windows and consumer capabilities, and retains the referenced approval independently.

## 1. 登记 / Register

下面是一个资产目录来源的登记结构示例。请填入获准的真实引用、ID 和 UTC 有效期。日期用于说明格式。首次启动时每份授权都必须生效。其他来源（权限、调用、审批、业务结果等）使用其对应的[导出格式](live-feed.md)，且需要各自的登记和授权。

The following is an illustrative registration for one directory source. Replace the references, IDs and dates with actual approved values. Each source and consumer must have an active authorization at initialization. Register additional source formats separately when their evidence is needed.

```json
{
  "schema": "catchclaw.runtime-field-registration/v1",
  "authorization_ref": "operator-approval-reference",
  "tenant_id": "my-tenant",
  "region": "my-region",
  "sources": [{
    "source_id": "agent-directory",
    "schema": "catchclaw.agent-directory-export/v1",
    "scope": {"environment":"development", "connector":"owned-agent"},
    "authority_ref": "directory-owner-approval",
    "not_before": "2027-01-01T08:00:00Z",
    "expires_at": "2027-01-01T18:00:00Z"
  }],
  "consumers": [{
    "consumer_id": "local-reviewer",
    "scopes": [{"environment":"development", "connector":"owned-agent"}],
    "capabilities": ["status", "audit", "operations"],
    "not_before": "2027-01-01T08:00:00Z",
    "expires_at": "2027-01-01T18:00:00Z"
  }],
  "max_source_age_seconds": 300,
  "max_audit_entries": 10000,
  "enable_field_workspace": true,
  "background_preflight_interval_ms": 1000,
  "background_preflight_batch_limit": 16
}
```

保存为 `approved-registration.json`。`status` 查看来源状态，`audit` 查看本消费者的历史回执，`operations` 查看获授权范围的积压和后台进度。需要拟执行操作核对时另行登记 `preflight`。要跨平台关联，还需要 `correlate` 与完整的任务映射及跨范围授权。每条决策都以实际收到的证据为依据，单一资产目录无法支持完整授权核对。

Save as `approved-registration.json`. The sample scopes permit status, personal review receipts and operational progress. Preflight and correlation require their own capabilities and complete applicable evidence. Correlation also requires registered task mappings and authorization for every required scope. A directory export alone is insufficient for a preflight decision.

## 2. 创建并启动 / Initialize and start

在解压发行套件后的目录执行，Windows PowerShell 使用 `./catchclaw-runtime.exe`。目录必须是新目录。把它放在安装目录外、仅操作员和授权进程可访问的路径。Windows 先检查父目录的访问控制列表，Unix 先保护父目录。初始化结果仅返回路径。

Run in the extracted suite, using `./catchclaw-runtime.exe` on Windows. The destination must be new. Choose a private path outside the installation and verify its parent directory permissions (including Windows ACLs). Initialization prints paths only.

```sh
./catchclaw-runtime --init-field ../field-data --registration ../approved-registration.json
./catchclaw-runtime --config ../field-data/config.json --state ../field-data/state --listen 127.0.0.1:8080
```

配置内容、登记副本和状态均单独保存。`credentials/index.json` 列出每个身份的令牌文件相对路径、代次和授权期限。只将对应的单份令牌交给已批准的来源或消费者。配置仅保存令牌摘要。凭据与状态均应纳入本机权限和备份管理，避免公开工单、日志、截图、命令参数与版本控制。

The workspace contains the configuration, registration copy, durable state and a credential index. `credentials/index.json` lists each identity's relative token-file path, generation and expiry. Distribute only the individual file to the corresponding approved producer or consumer. The configuration stores token digests. Protect state and credentials from disclosure in tickets, logs, command arguments, screenshots and source control.

## 3. 接入并核对 / Deliver and review

来源按[本机推送契约](live-feed.md)提交与登记一致的导出；首批为序号 1，后续连续递增。同一原始批次可按原序号安全重投。浏览器在 `enable_field_workspace` 明确开启时可访问 [http://127.0.0.1:8080/runtime/](http://127.0.0.1:8080/runtime/)；使用消费者身份、当前代次及其独立令牌连接。网页按授权范围查看来源、复核拟执行操作和历史回执。现场视图隐藏合成示例按钮和合成默认值。`GET /readyz` 核对存储与配置可用性，`GET /v1/runtime/operations` 提供限定范围的接收与计算进度。

Deliver the registered export format using the local intake contract. Begin at sequence 1 and advance continuously; retry the exact same bytes with their original sequence. With explicit `enable_field_workspace`, open the local runtime desk and enter the registered consumer identity, generation and individual token. Field views do not offer synthetic defaults. `GET /readyz` checks store/configuration availability; the authorized operations endpoint reports scoped progress. Browser access supports review and does not publish evidence or acquire execution admission.

重启时使用同一配置和状态目录。凭据轮换、来源撤权或配置修订均按[服务契约](runtime-service.md)进行。过期、来源缺证和积压会影响结论。未采用原来授权范围的新现场工作区需要重新登记。停止服务后再备份状态与当前配置，并在独立目录对照来源回执完成恢复核验。

Restart with the same configuration and state directory. Follow the service contract for credential rotation, revocation and configuration changes. Expired credentials, missing evidence and backlogs affect decisions. For a separate authorized workspace, create a fresh registration. Stop the service before backing up both databases with their current configuration, then compare source receipts in a separate recovery directory.

## 4. 现场验收 / Field acceptance

首次使用可先完成 `--exercise-demo` 的合成回路，再使用自己的获准来源验证格式、范围和连贯序号。企业试点的独立记录、20 组配对与 30 天随访仍按 [#43](https://github.com/Coff0xc/catchclaw/issues/43) 取证。百万级性能依据 [#80](https://github.com/Coff0xc/catchclaw/issues/80) 独立测量。

Start with `--exercise-demo` to confirm installation and a synthetic round trip. For a real deployment, separately verify source coverage, authority, semantics, and operational recovery. Issue #43 defines the independent paired trial and recurrence observation requirements. Issue #80 governs the performance acceptance.
