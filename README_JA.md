# CatchClaw · AI のリスクと修正結果を手元で確認する

[English](README_EN.md) · [简体中文](README.zh-Hans.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

MCP サービスのアクセス権を修正した 10 分後、ゲートウェイの設定が以前のルールに戻りました。**support-mcp** の記録をたどると、最初の確認には合格したのに、なぜ同じ案件が再び対応中になったのかが分かります。

画面の対応言語は英語と簡体字中国語です。**演習には合成データだけをお使いください。** 顧客環境への接続は不要です。本番の設定変更や外部チケットのクローズは行いません。演習結果だけで本番環境の検証範囲は判断できません。

独立した[ランタイムサービス](docs/enterprise/runtime-service.md#english)では、認可されたイベント受信、実行前の権限確認、複数プラットフォームの呼び出し関連付けを試せます。英語のガイドにローカル合成演習があります。

[セキュリティスイートの導入](docs/enterprise/suite-release.md) · [認可されたローカル作業環境](docs/enterprise/field-workspace.md) · [継続的な OTLP 取り込み](docs/enterprise/runtime-spool.md) · [製品の受入基準](docs/enterprise/production-readiness.md)

[ランタイム作業画面](docs/enterprise/runtime-workbench.md)で、認可された AI 資産の一覧、根拠情報、複数プラットフォームにわたる動作を確認できます。承認済みの[インフラ](docs/enterprise/local-asset-catalogs.md)、[モデル](docs/enterprise/local-model-catalog.md)、[MCP 構成](docs/enterprise/local-mcp-catalog.md)のエクスポートを取り込めます。[ローカルのパッチ確認](docs/enterprise/supply-patch-review.md)は独立して取得した稼働バージョンと提供元の情報を照合します。[検証記録](docs/enterprise/ai-security-platform-iteration-acceptance.md)に確認済みの範囲を記載しています。

[AI API と MCP の外部公開状態の確認](docs/enterprise/perimeter-posture-review.md)では、承認済みの資産情報、ゲートウェイ構成、既存の独立した外部観測を照合し、公開範囲、認証、復旧の観測結果を確認します。

## 起動する

ZIP 名は `catchclaw-workbench-` で始まり、OS 名が `windows`、`darwin`（macOS）、`linux` のいずれかで続きます。64 ビットの Intel または AMD 製 CPU なら `amd64`、Apple シリコン搭載 Mac などの ARM64 端末なら `arm64` を選びます。

1. [Workbench packages](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) で、信頼できるコミットのビルドが成功したことを確認します。OS と CPU に合う ZIP と、同じビルドの `SHA256SUMS` をダウンロードします。これらの署名なしの成果物は 7 日間保存されます。汎用 CLI は別配布です。
2. [チェックサムの確認手順](docs/enterprise/workbench-packages.md)に従い、ZIP 全体を展開します。配布元の信頼性も別途確認し、所属組織の承認手続きに従ってください。
3. Windows では `Start-CatchClaw.cmd`、macOS では `Start-CatchClaw.command` を開きます。Linux では展開先で `./Start-CatchClaw.sh` を実行します。端末は開いたままにします。ブラウザーが起動しない場合は、端末に表示された `127.0.0.1` の URL をポート番号ごとブラウザーに貼り付けます。

保存期間が過ぎた場合はソースから起動できます。Go 1.26 以降とプロジェクトの依存パッケージを用意し、リポジトリのルートで次のコマンドを実行します。

```sh
cd go
go run ./cmd/catchclaw-workbench --open
```

## 最初の確認から順に試す

空のセッションで **Guided shift → Start exercise → Run check** を選びます。`support-mcp` を開いてから演習に戻り、**Verify repair**、**Run follow-up** の順に進めます。続いて新たな接続先の管理者と、`DEMO-MCP-01` に関係する 3 件のデプロイを確認します。[全 7 ステップ](docs/enterprise/guided-shift.md#en)でローカルの合成データを使います。

## 別のセッションで全案件のサンプルを確認する

1. **Overview** でガイド付き演習の下までスクロールし、**Load sample**、**Open support-mcp** の順に選びます。
2. **Verify the repair** を選びます。12:21 UTC 時点の記録では、案件を終了できるという判定です。ページ上部には最新の状態が表示されます。
3. **Verify with follow-up** を選びます。12:31 UTC に以前のルールへ戻ったことが確認できます。**Verification runs** で 2 回の結果を比較します。
4. **Advisories** で **DEMO-MCP-01** を探します。1 件目では問題が再発しています。2 件目は対象のバージョンが今も稼働しているか確認してから、更新の要否を判断します。3 件目は稼働中のバージョンが未確認です。

初期設定では作業内容をメモリに保存します。[T-17 の時系列](docs/enterprise/refund-timeline.md#en)を表示する場合のみ、合成イベント用の一時データベースを 2 つ作成し、処理終了時に削除します。端末で `Ctrl+C` を押すとプログラムが終了し、セッションの内容は消えます。ブラウザーのタブを閉じてもプログラムは動き続けます。**MCP cases** や **Shared service** などの[ガイド付き演習](docs/enterprise/guided-exercise.md)は、それぞれ空のワークスペースで始めてください。[合成データを使った Go レポートの読み込み](examples/enterprise/workbench/README.md)と[作業内容のローカル保存](docs/enterprise/local-workspace.md)も利用できます。

[製品概要](README.md) · [検証範囲と制約](docs/enterprise/README.en.md) · [セキュリティ](SECURITY.md) · [ライセンス](LICENSE)

以前のガイドはこのファイルの変更履歴で確認できます。
