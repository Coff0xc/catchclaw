# 工作台离线升级与回退演练 · Offline upgrade rehearsal

[#209](https://github.com/Coff0xc/catchclaw/issues/209) · [默认打包方式](workbench-packages.md) · [打包命令源码](../../go/cmd/package-workbench)

**仅限合成材料。** `offline-stage` 只把核对通过的候选 ZIP 和 `state.json` 写入新目录。它不解压、不启动程序、不改安装位置、不读写运行中工作台的状态。收据的 `status: staged` 表示暂存完成。演练签名和授权不能充当项目发布签名、企业批准、客户证据或上线许可。

**Synthetic only.** A successful stage writes a verified ZIP and `state.json` to a fresh private directory. The command performs no extraction, activation, migration or update of a running workbench. Demo signatures carry no official release authority or customer approval.

## 运行 · Run

使用可信本地源码、已缓存的依赖和兼容的 Go 工具链。从仓库根目录进入 `go`，在接收方控制的私有目录下选择三个全新路径。以下 PowerShell 示例适用于 Windows x64。其他平台把 `$target` 换成 [六种支持的标识](workbench-packages.md) 之一。环境变量只作用于当前终端。

Use a trusted local source tree, a locally installed Go toolchain and a populated module cache. Start at the repository root. Choose a private parent with trusted filesystem permissions. Replace `windows-amd64` with your target. On Unix, set the same environment variables with `export` and use a private directory such as one created by `mktemp -d`. The CLI flags are identical.

```powershell
Set-Location go
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$target = 'windows-amd64'
$parent = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $parent | Out-Null
$lab = Join-Path $parent 'synthetic'
$up = Join-Path $parent 'upgrade'
$down = Join-Path $parent 'rollback'
$receiver = Join-Path $lab 'receiver'

go run -mod=readonly ./cmd/package-workbench offline-demo --target $target --out $lab
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }

go run -mod=readonly ./cmd/package-workbench offline-stage --target $target --trust "$receiver/trust.json" --current "$receiver/$target-current.json" --authorization "$receiver/$target-upgrade.json" --manifest "$lab/v2/$target.json" --packages "$lab/v2" --out $up
if ($LASTEXITCODE -ne 0) { throw 'Upgrade rejected' }
```

下一个命令故意复用升级许可请求回退。应返回非零并保持回退目录不存在。再使用独立回退许可，检查新候选与原始状态是否逐字节一致。

The first request below deliberately reuses the upgrade permission for a downgrade. Expect a nonzero exit and no output directory. The next request supplies the separate rollback authorization. The two state hashes must match.

```powershell
go run -mod=readonly ./cmd/package-workbench offline-stage --action rollback --target $target --trust "$receiver/trust.json" --current "$up/state.json" --authorization "$receiver/$target-upgrade.json" --manifest "$lab/v1/$target.json" --packages "$lab/v1" --out $down
if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath $down)) { throw 'Invalid rollback accepted' }

go run -mod=readonly ./cmd/package-workbench offline-stage --action rollback --target $target --trust "$receiver/trust.json" --current "$up/state.json" --authorization "$receiver/$target-rollback.json" --manifest "$lab/v1/$target.json" --packages "$lab/v1" --out $down
if ($LASTEXITCODE -ne 0) { throw 'Rollback rejected' }
Get-FileHash -Algorithm SHA256 -LiteralPath "$receiver/$target-current.json","$down/state.json"
```

`offline-demo --target all` 一次构建六个平台，暂存时逐个指定目标。`v1` 和 `v2` 是包外登记的合成代次。便携演练在同一源码上独立编译两次，仅为 `v1` 设置不同的 Go build ID。`v2` 使用默认打包器。两者的规则和语言内容版本应一致。下文的历史对照使用两份不同源码，单独验证兼容性。

Use `offline-demo --target all` for all six platforms. Stage one named target per invocation. The portable demo assigns generation numbers only in the external release records. Its first binary has a synthetic Go build ID. The second uses the default reproducible builder. Both share the same source and content versions. The historical test below compiles two distinct source trees.

## 信任边界 · Trust boundary

| 材料 / Input | 接收方检查 / Receiver decision |
| --- | --- |
| `receiver/trust.json` | 固定两个不同的公钥和角色，分别验发布清单和转换授权。Keep both public keys under independent receiver control. |
| `receiver/<target>-current.json` | 受信的当前状态快照，必须逐字段匹配签名授权的起点。The exact installed generation and all digests must match the signed starting state. |
| `receiver/<target>-upgrade.json` 或 `-rollback.json` | 接收方签名覆盖双方身份、精确起止状态、动作和有效期。Each signed permission covers one direction, both identities, the complete transition and its validity window. |
| `v1/<target>.json` 或 `v2/<target>.json` | 发布方签名覆盖版本、平台、归档和程序、工具链、内嵌内容、全部成员与校验清单。The permission pins a digest of the complete signed release descriptor. |
| `v1/` 或 `v2/` | 读取给定目标的 ZIP 和同批次的外部 `SHA256SUMS`。The target determines the filename. No member path is extracted. |

演练在内存中分别生成两个临时 Ed25519 密钥。只有公钥、签名和合成材料落盘。接收方必须通过独立可信路径保管公钥与当前状态，不能从待核验 ZIP 获取它们。一台演练机同时模拟两个角色，无法证明生产环境的职责分离。允许在同一有效期内重复复验同一状态与目标，每次必须使用新目录。这里没有在线撤销、不可回滚的状态存储或一次性授权消费机制。若接收方信任文件、当前快照或系统时间失去可信来源，应停止交接。

Two ephemeral Ed25519 key pairs exist only in the demo process. Keep the public trust file and current state separate from incoming packages. The receiver checks canonical JSON against the pinned roles. Duplicate fields, unrecognized fields and mismatched signatures stop processing. This single-machine exercise simulates both roles. It assumes trusted receiver storage and time. The same approved transition can be rechecked within its window using a fresh directory. No online revocation service or durable anti-replay counter is provided. [Go Ed25519 verification](https://pkg.go.dev/crypto/ed25519#Verify)

- 演练授权自签发时刻起生效，24 小时后失效，结束时刻不包含在内。命令用接收机当前时间分别在核验前、写入前、提交状态前检查，不接受 `--at`。升级要求代次严格递增。回退要求严格递减、`--action rollback` 和对应的回退授权。An expired, missing or mismatched permission cannot authorize staging.
- 外部校验清单须对应单目标或六目标固定顺序。校验 ZIP、内部清单、成员顺序与权限、启动器、说明、许可材料、程序版本信息和构建目标。普通输入须为常规文件。文档上限 1 MiB，ZIP 上限 96 MiB，单成员 128 MiB，解压总量 160 MiB，归档成员和内嵌资源各至多 128 项。The verifier matches the signed archive digest before ZIP parsing and the executable digest before static Go build metadata checks. [Go ZIP reader](https://pkg.go.dev/archive/zip#NewReader) · [Go build information](https://pkg.go.dev/debug/buildinfo#Read)
- `rule_version` 覆盖构建目标选择的本项目 Go 源文件及嵌入的 `material/`、`sample/` JSON，非规则代码变化也可能使版本变化。`language_version` 覆盖独立工作台的 `web/` HTML、JS 和 CSS，包括双语界面。发布方记录各内嵌文件的名称、大小、摘要和二进制偏移。接收端重新读取对应字节计算摘要，Go 源码摘要服从已签名的构建登记。These conservative content versions cover the standalone application. They make no claim of human translation review, source reconstruction from a binary or a separately versioned CLI catalog.
- 新目录请求 `0700`，文件以 `0600` 排他创建。Windows 还需确保父目录访问控制仅允许预期用户。成功退出并返回 `staged` 后才可采用候选状态。失败或中断后保留原版本与原状态，将不完整目录隔离，重新核准后换新路径复验。Never treat a partial directory or an absent receipt as a successful upgrade. [Go rooted filesystem access](https://pkg.go.dev/os#Root)

## 复现与实测 · Reproduction and observed results

以下命令在 `go` 目录运行。前两个测试组可使用当前检出。历史用例需独立、可信且保持原始字节的 [#203 源码快照](https://github.com/Coff0xc/catchclaw/commit/8b7430146244c4f0714d4baa3d5b1f53ae63b674)，包括根目录 `LICENSE`、`LEGAL.md` 和 `go/`，固定存放于仓库根目录下的 `dist/platform-100/recovery-from-203/`。普通测试不会下载或运行历史版本。仅在已验证本地源码可信时显式启用历史测试。

Run from the Go module. The historical test requires a trusted byte-preserving copy of commit `8b7430146244c4f0714d4baa3d5b1f53ae63b674` in the fixed directory above. Provide the original legal files and Go tree. No command downloads this snapshot. The two build tests are opt-in. Only the historical test runs the workbench, using two independently compiled local executables whose bytes match the corresponding verified packages. It never executes a supplied ZIP.

```powershell
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
go test -count=1 -run '^Test(Offline|SixReproducible|ArchiveRejects|DependencyBoundary)' ./cmd/package-workbench
go vet ./cmd/package-workbench
golangci-lint run ./cmd/package-workbench

$env:CATCHCLAW_OFFLINE_ALL = '1'
go test -count=1 -timeout=15m -v -run '^TestOfflineSixPlatforms$' ./cmd/package-workbench

$env:CATCHCLAW_OFFLINE_PREVIOUS_203 = '1'
go test -count=1 -timeout=5m -v -run '^TestOfflinePrevious203$' ./cmd/package-workbench
```

本机以 Go 1.27.5 在 Windows amd64 上使用 [#213 的工作台源码](https://github.com/Coff0xc/catchclaw/commit/e43c572b41361a97f383c766cb4ff386fb78f832) 和本次打包命令变更完成隔离复验。六个目标均独立构建演练前版、演练新版和默认包。新版与默认 ZIP、外部校验清单逐字节相同。每包核对 15 个成员、50 个内嵌资源，六次批准升级和六次批准回退全部通过，串平台和误用升级授权回退全部拒绝。以下摘要只对应此快照。

All six targets were cross-built on Windows amd64 with Go 1.27.5 from the #213 workbench snapshot and this packaging change. Each second-generation ZIP and the batch checksum file matched the default output byte for byte. Six upgrade and six rollback stages passed. All cross-target requests and reused upgrade grants for rollback were rejected. Non-host packages received static checks only.

| 目标 / Target | ZIP bytes | SHA-256 |
| --- | ---: | --- |
| `darwin-amd64` | 6156907 | `0f551bc890467f711db5af98c24dbb3809bf86d0fb390ae49f62d7f17af02782` |
| `darwin-arm64` | 5719284 | `f34c1d91733e91dec6f38a2d4e6b0f6edbad472362e56e11a8f8946516b93ffe` |
| `linux-amd64` | 6070032 | `beed15ff5b5a017d10ff5e2184e7b59891b7a5047ab74348e6ce6fd44928e666` |
| `linux-arm64` | 5526218 | `d63917246e7621dbd8e839e3c0aa026491192d2875ca105f922fe78305a386ca` |
| `windows-amd64` | 6208573 | `85043cdb1049eaa2e1e9535c4b8527400ca2e524ed006a8c7a5fc234be9a132f` |
| `windows-arm64` | 5590671 | `45776e96f40b186063e8f378c376630bfb5bebedf28cb5b923c24b8faba7ca0f` |

历史对照中，#203 的 Windows x64 归档为 6,070,782 字节，摘要为 `1e195c4f0205dea16a19860432eb4ded09f4cd1372a0b3b1c7ef55a609b5f25e`。两代内嵌资源由 48 项变为 50 项，规则和语言内容版本均发生变化。独立构建的工作台用 `--reports <synthetic-directory> --check` 读取同一份 10 报告清单，依次验证原版、拒绝错包后的原版、授权升级后的新版、拒绝错误回退后的新版、授权回退后的原版。五次结果均为 14 案、37,465 字节，SHA-256 为 `f3b1aa0e63d9c19d4f3f1d0a74f4687e9a96dfc6d07b20e402a5150575d2096a`。两代包、接收方材料及原始合成清单的前后摘要一致。

The historical Windows run produced byte-identical output across five checks of the same ten-report fixture, including rejection and explicit rollback. Both generations, the receiver material and the reports were unchanged. Additional negative tests cover damaged or ambiguous JSON, a foreign signer, altered expiry, omitted or modified members, inconsistent signed package metadata, changed embedded bytes and expiry at each staging checkpoint. The evidence concerns read-only manifest compatibility. It does not establish native execution on the other five targets or compatibility of live customer state.

### Git 换行与原件校验 / Git line endings and exact inputs

在 #203 上，Git 的 `core.autocrlf` 设置会改变网页资源字节。同一提交的两次 Windows amd64 实测中，默认 CRLF 工作树的语言资源摘要为 `c471bb54…776ca4`，以 `git -c core.autocrlf=false archive` 导出的 LF 版本为 `a54bd842…e5f0b2`。两个清单对应不同的程序和 ZIP。上述数字仅适用于当次构建。历史测试按[完整摘要](../../go/cmd/package-workbench/offline_recovery_test.go)识别这两组输入，并分别固定 Windows amd64 与 Linux amd64 的规则来源。正式验包依然逐字节核对该次授权清单。

The historical fixture test accepts two measured inventories of the same commit, one per line-ending convention. It pins the selected Go source inventory separately on the two tested native targets. Other hosts only have the static UI fixture check. Distribution verification still binds the one authorized archive, executable, rule set and embedded resources. It never substitutes an alternate digest or normalizes any signed input.
