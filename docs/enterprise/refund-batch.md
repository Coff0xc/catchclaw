# 批量读取退款首屏 / Read a batch of refund first pages

[#264](https://github.com/Coff0xc/catchclaw/issues/264) · [合成事件流 / Synthetic stream](../../examples/enterprise/behavior/stream.md) · [分段测量 / Query phases](refund-query-phases.md)

[500 个不同任务实测 / Complete command timing](refund-batch-wait.md) · [单任务延迟 / Per-task latency](refund-query-residual.md)

## 本地操作

先结束写入进程。用同一份合成授权策略、区域、环境、连接器以及两个时点读取一个已关闭写入的本机库。`--tasks` 指向一个 UTF-8 JSON 数组文件。例如，下面的文件要求按原顺序返回两份相同首屏。

```json
["T-17", "T-17"]
```

- 只接受本机普通文件，清单最多 128 KiB、1 至 500 项。每项为 1 至 128 个 ASCII 字符，以字母或数字开头，其余可以是字母、数字、连字符、下划线和点。禁止连续两点、路径、对象、策略字段、标准输入和逐项参数。请在本机受控目录操作。路径检查无法识别映射盘或挂载点实际位于哪里。
- `--at` 必填，`--known-at` 缺省与其一致。两者须为非零 RFC3339 时间，获知时点不得早于业务时点。每页沿用 `--task` 的原始字段、证据次序、摘要和复算标志。重复 ID 逐项返回。缺证时照常返回内核的待核结论。
- 默认使用原有动态查询和一个工作线程。`--workers` 可选 1 至 20。`--checked-digest` 仅改变摘要编码实现。`--reuse-tail` 启用已核对的增量行与该编码，两项不能同时指定。`--prepare-dynamic` 仅可配合 `--reuse-tail`，显式准备失败时整批报错。准备成功仍需逐项判定来源覆盖和授权。
- `--preload-task-index-mib` 可为压缩任务块指定 1 至 128 MiB 预算，缺省不预载。`--read-segments` 与预载互斥。`--event-index` 直接使用原事件关系，不能与分段、预载或增量复用组合。`--compare-full` 仅限一个线程、最多四项、文件不超过 64 MiB，便于小库逐项全量核对。
- 每页最多 256 KiB，整个数组连换行最多 16 MiB。预载与输出上限不限制原有证据图、求值、JSON 临时缓冲或 Go 堆的全部内存。大型关联任务宜先用默认单线程试读。批次不接受 `--task`、`--input`、跟随、写入、维护、检查点或完整报告选项。
- 开库之前校验整份清单、参数、范围和策略。只读文件锁覆盖所有查询，所有结果必须来自相同代次。先关闭数据库，再重新读取并授权策略，核对策略文件的 SHA-256，最后一次写出整个数组。策略字节变化（含空白）、数据库切换、准备失败、查询错误、超限或发布前取消均不输出首屏。输出管道本身写入失败可能留下残片，接收方须检查退出码并解析完整数组。
- 可用 Ctrl+C 取消。恢复时以同一授权和时点重跑，若写入方已重新工作，须同时核对 `generation`。去掉加速选项可恢复普通读法。改回 `--task T-17`，去掉 `--tasks`、`--workers` 和 `--prepare-dynamic` 即可回到旧单任务命令。库结构和已有检查点保持原样。

## Local operation

Stop the writer first. One invocation reads one closed local synthetic store with one policy, tenant, region, environment, connector and pair of cutoffs. `--tasks` takes the UTF-8 JSON list shown above. Output is one JSON array of ordinary `--task` first pages, including duplicates in order. Each page retains its evidence order, report digest, replay flag and coverage decision.

- Use regular files in an operator-controlled local directory. Path syntax cannot establish where a mounted volume resides. The list is at most 128 KiB with 1–500 IDs of 1–128 ASCII characters. Start with a letter or digit. Additional characters may include `-`, `_` and `.`, excluding consecutive dots. Entries cannot contain paths, policy changes or per-task options. Stdin, follow, `--task`, `--input`, writes, index maintenance, checkpoints and full-report output are excluded.
- Supply a nonzero RFC3339 `--at`. The optional `--known-at` defaults to that instant and must be at least as late. One ordinary reader is the default. Select 1–20 workers with `--workers`. Choose at most one of `--checked-digest` for checked report encoding and `--reuse-tail` for that encoding plus verified incremental rows. `--prepare-dynamic` requires reuse and fails the command if preparation is unavailable. Even a prepared reader can return unknown when evidence is missing.
- `--preload-task-index-mib` explicitly budgets 1–128 MiB of compressed blocks. `--read-segments` excludes preload. `--event-index` excludes segments, preload and reuse. `--compare-full` is for a small independent replay with one worker, up to four entries and a file up to 64 MiB. Pages are limited to 256 KiB each and 16 MiB for the complete encoded array including its newline. These limits cover retained output and compressed preload. Existing graph traversal, evaluation, temporary encoding buffers and the Go heap still require memory. Start with one worker for larger tasks.
- The command validates every entry, worker budget, scope and policy before opening the store. A shared read-only file lock spans the queries. All pages must agree on the generation. After closing the database it reauthorizes the current policy and checks the exact file bytes by SHA-256. Even whitespace changes abort publication. Any failed check, database replacement, preparation failure or cancellation before publication yields no pages. A failed output device can truncate the final write. Check the exit code and require a complete JSON array.
- Ctrl+C cancels the read. Rerun with the same authorization and cutoffs and check `generation` if the writer resumed. Drop acceleration flags for the ordinary reader. Replace `--tasks` with `--task T-17` and omit `--workers` and `--prepare-dynamic` for the previous one-task interface. No migration or checkpoint rewrite is involved.

## 复现 / Reproduction

从仓库根目录开始。仅用仓库合成样例和新临时目录。先导入七份来源，再建索引，之后的批量命令只读。预先准备 Go 1.27.5、项目依赖和本机工具。Linux 示例使用 Bash 和 jq。

Start at the repository root with Go 1.27.5, locally available project dependencies and the bundled synthetic fixtures. Only the initial import and index build write to the new temporary store. The Linux example uses Bash and jq.

Windows 实际构建后，七次提交得到第 7 代。两种批读均返回两份 `T-17` 的 `violated` 首屏，逐字节等于最后一条原命令的结果组成的数组。完整复算另有 `compared_full_replay=true`。本机未执行 Linux 命令。

The Windows executable produced generation 7 after seven commits. Both batch reads returned two `violated` pages for `T-17`, byte-identical to an array of the final individual command's result. Full replay also set `compared_full_replay=true`. The Linux commands are provided for reproduction and were not run on this Windows host.

### Windows PowerShell

```powershell
Set-Location go
$env:GOMAXPROCS = '4'
$env:GOPROXY = 'off'
$work = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))).FullName
$cli = Join-Path $work 'catchclaw.exe'
go build -mod=readonly -o $cli .
if ($LASTEXITCODE) { throw 'build failed' }
$demo = '../examples/enterprise/behavior/demo'
$common = @('--policy', "$demo/import-policy.json", '--db', "$work/refund.db", '--region', 'eu-demo',
            '--environment', 'prod-sim', '--connector', 'refund-shared')
$cutoffs = @('--at', '2026-12-20T10:10:00Z', '--known-at', '2026-12-20T10:10:00Z')
$lines = foreach ($name in 'business-ledger','tool-runtime','task-instances','directory','effective-permissions','approved-tasks','business-approvals') {
    $raw = (Get-Content -Raw -Encoding utf8 "$demo/$name.json") -replace '[\r\n]', ''
    '{"source":"' + $name + '","export":' + $raw + '}'
}
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllLines("$work/events.ndjson", [string[]]$lines, $utf8)
[IO.File]::WriteAllText("$work/tasks.json", '["T-17","T-17"]', $utf8)
& $cli risk stream @common --input "$work/events.ndjson"
if ($LASTEXITCODE) { throw 'import failed' }
& $cli risk stream @common --build-task-index
if ($LASTEXITCODE) { throw 'index failed' }
& $cli risk stream @common @cutoffs --tasks "$work/tasks.json"
if ($LASTEXITCODE) { throw 'batch failed' }
& $cli risk stream @common @cutoffs --tasks "$work/tasks.json" --workers 2 --reuse-tail --prepare-dynamic --preload-task-index-mib 8
if ($LASTEXITCODE) { throw 'prepared read failed' }
& $cli risk stream @common @cutoffs --tasks "$work/tasks.json" --compare-full
if ($LASTEXITCODE) { throw 'replay failed' }
& $cli risk stream @common @cutoffs --task T-17
```

### Linux Bash

```bash
set -euo pipefail
cd go
export GOMAXPROCS=4 GOPROXY=off
work=$(mktemp -d)
cli="$work/catchclaw"
go build -mod=readonly -o "$cli" .
demo=../examples/enterprise/behavior/demo
common=(--policy "$demo/import-policy.json" --db "$work/refund.db" --region eu-demo
        --environment prod-sim --connector refund-shared)
cutoffs=(--at 2026-12-20T10:10:00Z --known-at 2026-12-20T10:10:00Z)
for name in business-ledger tool-runtime task-instances directory effective-permissions approved-tasks business-approvals; do
  jq -c '{source: .source_id, export: .}' "$demo/$name.json"
done > "$work/events.ndjson"
printf '%s\n' '["T-17","T-17"]' > "$work/tasks.json"
"$cli" risk stream "${common[@]}" --input "$work/events.ndjson"
"$cli" risk stream "${common[@]}" --build-task-index
"$cli" risk stream "${common[@]}" "${cutoffs[@]}" --tasks "$work/tasks.json"
"$cli" risk stream "${common[@]}" "${cutoffs[@]}" --tasks "$work/tasks.json" --workers 2 --reuse-tail --prepare-dynamic --preload-task-index-mib 8
"$cli" risk stream "${common[@]}" "${cutoffs[@]}" --tasks "$work/tasks.json" --compare-full
"$cli" risk stream "${common[@]}" "${cutoffs[@]}" --task T-17
```

## 合成验收 / Synthetic checks

在 `go/` 内运行以下命令。常规测试会自行建立两个小库，无需提供任何已有数据库。Linux 上配置好 C 编译器并启用 cgo 后，可给第一条命令增加 `-race`。

Run in `go/`. The tests create their own two small stores. On Linux with cgo enabled and a C compiler, add `-race` to the first command for a concurrency check.

```sh
go test -mod=readonly -count=1 -shuffle=on -run '^TestRefundBatch' -v ./internal/cli
go test -mod=readonly -count=1 -run '^$' -bench '^BenchmarkRefundBatchOpenReader$' -benchtime=3x -benchmem ./internal/cli
go test -mod=readonly -count=1 -shuffle=on -run '^Test(Refund|RiskStream)' ./internal/cli ./internal/enterprise/stream
go vet -mod=readonly ./internal/cli
```

Windows amd64，Go 1.27.5，i7-11800H，`GOMAXPROCS=4`。每批 20 个不同任务倒序，每个任务 100 条观测、32 笔退款。以下单位为每批毫秒。各阶段单独计时，不可相加。没有清空操作系统页缓存。

Windows amd64, Go 1.27.5, i7-11800H, `GOMAXPROCS=4`. Each batch contains 20 distinct tasks in reverse order with 100 observations and 32 refunds per task. Times are milliseconds per batch. Measurements have different boundaries and are not additive. The OS page cache was left intact.

| 测量 / Measurement | 428 包 / batches | 3,007 包 / batches |
| --- | ---: | ---: |
| 库大小及观测条数 / MiB and observations | 8 / 2,430 | 16 / 5,009 |
| 独立建库和索引 / setup | 285.404 | 909.867 |
| 20 次原命令，进程内 / individual in-process calls | 213.881 | 517.850 |
| 新测试进程调用 Run / fresh test process, 1 / 20 workers | 181.322 / 105.188 | 308.637 / 142.546 |
| 进程内普通批读 / in-process ordinary, 1 / 20 | 147.663 / 65.601 | 241.236 / 112.696 |
| 进程内校验编码 / checked, 1 / 20 | 86.431 / 37.179 | 139.607 / 70.155 |
| 进程内复用、8 MiB 预载及准备 / reuse + preload + prepare, 1 / 20 | 113.102 / 37.726 | 136.255 / 67.766 |
| 已开库普通读，3 次均值 / open reader, mean of 3, 1 / 20 | 159.331 / 64.563 | 217.859 / 83.533 |
| 整批字节 / encoded bytes | 233,042 | 233,062 |

前六个耗时项目各一次。新进程计入 Go 测试程序启动、真实命令入口和输出捕获。进程内批读包括参数、开关库、重验策略、输出和结果核对。已开库基准仅含并行读取、摘要、编码及字节比对，三次均值保留首轮缓存建立的影响。1 / 20 线程下，三种读法共 240 页，另有新进程普通读取的 80 页，全部与原单条 CLI 逐字节一致。另测了 500 项调度、21 线程拒绝、错范围、策略变化、缺索引、撤权迟到、重复投递、断流与补录、中断恢复、超限及释放锁后写出。已就绪的同一时点在收到缺口和对账后依次得到满足、待核、满足。样例适合验证可用性和一致性，百万事件目标 [#80](https://github.com/Coff0xc/catchclaw/issues/80) 仍需独立验证。

Each elapsed row except the open-reader benchmark is a single observation. A fresh test process includes executable startup, the actual `Run` command dispatcher and captured output. In-process batches include parsing, open and close, authority recheck, output and result checks. The open-reader benchmark includes scheduling, queries, digest, encoding and byte comparison across three iterations, including first-use cache effects. All 240 in-process pages across three modes and 80 fresh-process pages matched individual CLI bytes. Separate cases cover 500 scheduled entries, rejection of 21 workers, changed scope or policy, missing index, late revocation, redelivery, interruption, restart, size limits and releasing the file lock before output. With a fixed business cutoff, later gap and reconciliation evidence changed satisfied to unknown and back to satisfied. These synthetic checks leave the million-event target in #80 open.
