# AP22 首次源头读取布局 / AP22 first source-header read layout

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Checked historical read](refund-canonical-read.md) · [Verified base layout](refund-ap80-base-pack.md) · [Packed tail](refund-ap80-packed-tail-scale.md)

The previous ordinary frozen workload achieved the overall 100 ms P95 target on three paired runs. The first concurrent group still includes the cost of opening the source directory. In the prior packed-tail experiment this source read ranged from 3.0573 ms to 4,175.1116 ms under the recorded conditions. Since a fixed cutoff has one directory load followed by reuse, the first-group distribution and the full 500-request distribution must be recorded separately.

## 可选原始源头维护 / Optional original-header maintenance

The current source directory has two original bbolt trees. One contains source headers keyed by run identity; the other orders their exact receiver-available timestamps and identities. An ordinary query still checks the original clock prefix, source identity, authorized registration, header and independent gap state. On generation 428, the previous bounded read path fetched the original hash-keyed headers in clock order with targeted seeks.

The explicit maintenance action rebuilds just these two original trees with a tightly filled sorted layout. It retains the original bucket names, sequence numbers, keys, values and relative order. It independently hashes their length-framed contents before and after rebuilding, checks that the complete original clock and header directory are one-to-one and valid, and refuses publication if any of those checks differ.

The new marker `refund-source-header-layout/v1` records only the exact transaction, evidence generation, verified header count and ordered proof digest, protected by its own checksum. It selects lookup order exclusively. A current prepared marker allows a dense prefix of at least 128 headers and at least half of the verified source directory to fetch the original hash-keyed rows in ascending order. The rows are still decoded and checked in the original clock order, including earlier input errors. Sparse prefixes retain targeted seeks. Default thresholds, old databases and the original fallback reader remain supported. This deliberately makes no claim that a more densely filled bbolt tree guarantees a particular physical extent on a new device.

Maintenance only runs under the existing authorized scoped policy, with a valid task index and its current bounded incremental interval, and without a materialized checkpoint. It validates the exact prior compact-directory, packed-tail and packed-base seals individually. Each current layout is compared with independently verified original references, segments and facts. Complete compressed payload comparisons occur only during explicit maintenance. The successful transaction rebinds those exact, checked seals and the existing incremental run summary. An absent or older valid optional layout is left unavailable. A malformed, corrupt or impossible future seal, a source mismatch, or a canceled operation aborts the transaction. New evidence writes invalidate the source marker and the transaction-only tail/base layouts, according to their existing contracts. Exact receipt replays retain the original transaction.

原始头部事实仍来自原有两棵树。维护不采集外部数据、不变更事件或判断、也不引入覆盖镜像。有效 marker 只调整物理查找顺序；按原有知识时间、业务时间、来源注册、原始内容和错误顺序核验的路径保持。普通写入之后旧 marker 失效；明确准备并重验证后才可能再次启用。既有有效 compact/tail/base 分别回读其原始引用、压缩段及事实完整核验，才在同一事务重绑定，不将旧布局复活。

## 操作及核验 / Operation and verification

On a dedicated authorized local database copy:

```sh
catchclaw risk stream --policy <approved-local-policy.json> --db <dedicated-copy.db> --region <authorized-region> --environment <authorized-environment> --connector <authorized-connector> --repack-source-headers
```

The operator chooses the existing packed-base copy first, with the compact directory and packed tail already present. Verify the source file and the separate candidate's whole-file SHA-256 before maintenance and retain the exact output and candidate hash after closing. This maintenance is separate from all timed queries. It may transiently read the bounded compressed base to validate the existing copy, and it rewrites only the original header trees and the optional marker/seals.

The frozen synthetic runner explicitly accepts a distinct regular file named `source-reference-428.db`. Set `CATCHCLAW_REFUND_SOURCE_HEADERS_COPY` for `TestRepackRefundSourceHeaders`. It expects generation 428, index base 403, 428 source headers and 428 clock entries, a complete content digest and preservation of the three current physical layouts. The control source and any timed disposable copy are excluded from this maintenance.

For the independent closed read-only replay, set `CATCHCLAW_REFUND_SOURCE_HEADERS_VERIFY_COPY` for `TestVerifyRefundSourceHeaders`. It checks the touched task 3800, 101 selected observations from the original 1,000,109 observations, physical source/compact/base/tail selections and byte-identical ordinary, checked and normalized independent event/full-replay results.

## 逻辑查找证据 / Logical source lookups

The bounded ordinary miss reports `source_header_order`, `source_header_seeks` and `source_header_next`. A cache hit or original fallback traversal leaves these fields absent. For the fixed frozen cutoff, the [archived preparation](benchmarks/refund-prepared-candidate-loaded-reference1.json) records 428 visible original headers with no gap. The expected one initial directory load in each 500-query arm is:

| Prepared source | Lookup order | Original key seeks | Sequential cursor next |
| --- | --- | ---: | ---: |
| Existing packed base | targeted | 428 | 0 |
| Repacked authoritative source trees | prepared_dense | 1 | 427 |

The remaining 499 fixed-cutoff requests in both arms reuse the same validated directory. These are logical operations, with actual first-group and end-to-end latency, physical device load, preparation duration and evidence equality to be measured independently. Preserve every timed page's full frozen ordered digest and the ordinary base/tail/compact selection counts.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestSourceHeaderLayout' ./internal/enterprise/stream
go -C go test -mod=readonly -count=1 -v -run '^TestRiskStreamSourceHeaderLayoutCLI$' ./internal/cli
```

The local 133-header synthetic fixture (84,488 original header bytes) verifies 133 targeted seeks versus 1 seek and 132 next operations with unchanged source trees, all three prepared seals, historical query results, receipt contents and task references. The standalone 428-header fixture verifies 428 versus 1 + 427 logical operations, and the sparse four-header prefix remains targeted. The CLI's independent eight-header fixture reports 5,693 original bytes and verifies the checked page byte-for-byte after all three existing packs and source maintenance. Additional fixtures cover actual malformed original headers despite a current marker, original exception order, invalid optional layouts/seals, transaction rollback, cancellation, stale writes, read-only reopening and the materialized checkpoint guard.

These local fixtures verify identity and lookup work. The separate fresh-file comparison is required to establish any startup latency improvement or sustained P95 claim for the source layout.

## 首次请求诊断 / First-request diagnostics

For a timed bounded source-directory miss, three non-overlapping elapsed intervals are recorded as subsets of `source_read_ns`:

| JSON field | Actual interval |
| --- | --- |
| `source_clock_prefix_ns` | Original clock cursor traversal, cutoff checks and buffering visible clock keys |
| `source_header_lookup_ns` | Original header cursor operations and exact key matching, timed in one dense loop or summed across targeted lookups |
| `source_header_decode_ns` | Original header JSON decoding, authorized contract/format/identity/clock validation and insertion into the in-memory snapshot |

Marker lookup, density decision, sorted permutation, other allocation and timer bookkeeping remain in the enclosing `source_read_ns` interval. Cache hits and the original chronological fallback publish none of these fields. They do not alter which original bytes are read, which validations run or their error order. Old archived timing samples remain valid with absent fields. Timer resolution can report zero for a completed interval, which the optional JSON field omits. With mapped storage, decode interval wall time can include page faults when consuming the raw mapped value. Warm synthetic measurements or a separately controlled diagnostic are necessary before attributing that interval to JSON CPU cost. Fresh-file measurements must report these diagnostic intervals separately from the overall and first-group P95.

The [raw local fixture output](benchmarks/refund-source-header-layout-fixtures.txt) retains the targeted tests, the full stream package regression, the stream CLI regressions and Go vet. The two million-copy harnesses skip unless their dedicated local environment variables are supplied.

The [source phase fixture output](benchmarks/refund-source-read-phases-fixtures.txt) records the warm 428-head example, original fallback/cache regressions, the full stream package, old archived timing validation and Go vet. It is diagnostic evidence for the timers, independent of fresh-file cold measurements.
