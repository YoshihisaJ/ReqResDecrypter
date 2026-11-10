## v0.15.11 ネイティブScanner探査の素通し（fail-open）

Burp Scannerの標準挿入位置は、暗号化対象のパラメータを削除・改名・重複させたり、ヘッダーを改変したりして探査する。これらは拡張の「対象パラメータがちょうど1つ存在し、ヘッダーが整合する」前提を壊すため、従来は`BridgeEngine.outgoing`が`CB-PARAM`/`CB-INTRUDER`等で例外送出し、ハンドラが`drop()`していた。しかしドロップすると、その挿入位置をScannerは実際に撃てず、脆弱性を診断できない（カバレッジ欠落）。

本版では**fail-open条件を厳密に限定して**素通しする。`outgoing`冒頭で`scannerNative = scanner && STAGE無 && SEALED無 && BLOCK無`を判定し、この条件のときに限り、暗号化処理で例外が出ても元リクエスト（メソッド引数そのもの、無改変）を`Outgoing(request,null)`として返す。ハンドラ側は`apply()`書き戻しが`CB-HDR`で失敗した場合も、同条件なら元リクエストを`continueWith`する。

安全性の根拠（「平文を意図せず送信しない」との両立）:
- `scannerNative`経路のフィールドに入るのは、(a) 元の暗号文（Scannerが値を触っていない）、または (b) Scanner自身の攻撃ペイロードのみ。**ユーザの平文秘密はbaseリクエストの暗号文としてしか存在せず、この経路には現れない**。したがって無改変転送で平文秘密が漏れることはない。
- `STAGE`付き（拡張の挿入位置）は本文が平文テンプレートであり、絶対に素通ししない（条件から除外、従来どおりfail-closed）。`SEALED`/`BLOCK`はセッショントークンや編集状態を持つため同様に除外。
- `scanner=false`（Repeater/Proxy/Intruder）は`scannerNative`が偽となり、従来どおり厳格に遮断する。
- 素通し時は`flights`に登録しないため、対応する応答も`incoming`で素通しになり、Scannerは実サーバ応答をそのまま評価する。

既存のScanner回帰（routing/boundary/percent/mutations/staged）で遮断を期待するケースは、すべて`STAGE`付きのstaged経路（曖昧な対象、接続先・メソッド変更、絶対URIパス等）であり、本変更後も遮断を維持することを確認した。新規`ScannerNativePassThroughRegressionTest`で、ネイティブ探査の削除/改名/重複が素通しされ平文（CH2612）が出ないこと、非Scanner・Proxyが厳格遮断されること、staged平文探査がfail-closedで転送リクエストを返さないことを確認した。実Burpでの受入確認は未実施。特に`CB-HDR`書き戻しフォールバックはコアテスト対象外（`AesBridgeExtension`は非コンパイル対象）であり、実機確認が必要。

## v0.15.10 設定再適用後の平文編集の扱い

「平文編集」タブは、開いた時点の設定スナップショットを保持する。`edit()`はこれまで設定をオブジェクト同一性で検査していたため、鍵もルールも変えていない再適用（Apply・プロジェクト再オープン・ワークフロー編集）でもスナップショットが別物になり、編集した平文の暗号化を`CB-CONFIG`で弾いていた。

本版では、スナップショットが現在の設定と内容的に等価な場合に限り受け入れ、**現在の設定で暗号化し直す**。等価判定は内容ベースで、`AesCodec.sameCrypto`（鍵・IV・方式・エンコード・文字コード）、`BridgeRule.sameShape`（対象ホスト/方式/ポート/メソッド/パス正規表現/対象フィールド/プロファイル）、`BridgeConfig.sameCrypto`（プロファイル群と順序付きルール）で判定する。鍵やルールが実際に変わった場合、または拡張停止中（設定null）は等価判定が偽となり、従来どおり`CB-CONFIG`で遮断する。したがって、古い設定で平文を暗号化して送信することはない。常に現在の設定の鍵・ルールで暗号化し、封緘も現在の設定で行う。

暗号化失敗で送信を遮断する際は、遮断プレースホルダのヘッダに失敗理由をURLエンコードで載せ、送信直前の`validateInternal`で復号して`CB-EDIT: …: <理由>`として提示する。内部ヘッダはワイヤに出る前に除去・遮断する従来の扱いは変えていないため、理由文字列が標的サーバへ送られることはない。

回帰テスト`ReapplyEditSessionRegressionTest`で、等価再適用後に編集→封緘→送信が通り編集平文が現在の鍵で暗号化されること、鍵変更・ルール変更・停止中が遮断されることを確認した。実Burpでの受入確認は未実施。

## v0.15.9 古い編集セッションの扱い

Proxy以外のツールに残った古いSEALEDトークンは、現在のAPIルールに一致する場合に限って取り除き、そのツールの通常の送信として再評価する。トークンのない同じ通信はもともと送信できるため、遮断しても安全性は上がらない。Repeaterの平文は暗号化し、Intruderなどの平文は`CB-PLAIN`で遮断する。暗号文形式の値は復号できる場合だけ送る。設定停止中、APIルール不一致、Proxyでは遮断を維持する。平文のSTAGEはセッションが必要なので、無効なら引き続き遮断する。

## v0.15.0 Burp標準Macro連携の確認結果

今回の実装では、Tokenを最終リクエストへ反映するときに、画面のCurrentや前回実行の値を参照しません。`SessionHandlingAction.performAction()`が呼ばれるたびに新しいローカル領域を作り、その回のMacro結果から取得できた値だけを使います。この構成により、複数のMacroが同時に動いても、別の実行で取得したTokenが混ざる経路をなくしました。

Tokenの取得または更新に失敗した場合は、途中まで変更したリクエストを採用せず、Burpから渡された元のリクエストを返します。その後の暗号化処理で平文の送信を防ぐ既存の遮断処理は残しています。Resetや設定変更では世代番号を更新するため、すでに走っていた処理が遅れて完了してもCurrentを復活させません。

ScannerのToken更新では、Intruderから作られた有効なStageが残っている場合に元リクエストを基準として使い、ScannerがToken箇所へ挿入したペイロードをToken更新で上書きしないようにしています。Stageがない通信や、Session handling rule自体が適用されないScanner通信については、Burp Professional版での確認が必要です。

公開されているMontoya APIでは、Session handling actionへ渡されるMacro通信は実行済みです。そのため、拡張のTokenルールだけでMacro途中のリクエストを書き換えることはできません。途中でTokenを次のMacro通信へ渡す部分は、Burp Macro側の「Derive from prior response」を併用する設計です。ただし、暗号化されたMacro途中の通信が通常のHTTP handlerを通り、Burp側から復号済みレスポンスとして見えるかどうかは公式資料だけでは確定できません。最終リクエストへの反映は、Session handling action内でMacro結果を直接解析するため、途中通信がHTTP handlerを通らない場合でも実行できます。

保存データについては、Currentを含めず、TokenルールだけをBurpプロジェクトへ保存します。旧形式の`workflow`内にある`tokenRules`は読み替えます。ワークフロー部分が壊れている場合はTokenルールを無効にし、暗号プロファイルとAPIルールだけを復元します。

公式Montoya API 2026.7に対するコンパイルと、既存の暗号化・Intruder・Scanner回帰テストは成功しています。Burp Community版でのMacro通信と、Professional版でのScanner診断は未実施です。したがって、実際のUI表示、Sessions tracer、送信内容、Scannerの判定結果まで含めた受入確認は完了していません。

---

## v0.12.3 Proxy History注釈の取り扱い

- HighlightColorとNotesはBurpのProxy Historyから読み取るだけで書き戻さない。新しいHistoryの表示・選択をしても元の通信への注釈は変更しない。
- Notesは任意の機密情報を含み得る。表示用の列とツールチップ・検索条件でのみ使用し、Token Editorの設定JSONや前処理ペイロードへ自動で格納しない。
- Historyの「更新」を行うまでは色やNotesは取得時点のスナップショット。Filterは表示のみで認可・送信制限を保証しない。

---

## v0.12.2 History Filterの扱い

- Burp Target Scope内のみのチェックは専用Historyで表示する通信だけを絞る。送信可否の認可境界ではない。Scope外のAPIが選択される可能性は残るため、診断許可範囲と前処理の許可ホスト設定を別途確認すること。
- Host・Method・Status・検索文字列はローカルで絞り込む。Filter操作によってProxy History自体を削除・書換えしない。
- フィルタ用のScope情報はHistory読み込み時点のBurpの判定。BurpのScope設定変更後はHistoryの「更新」で取り直す。

---

## v0.12.1 ウィンドウ分離・有効化の安全性

- 独立したモーダル画面間でのみHistoryの選択値を移動する。History表示中はScopeの編集中フィールドを直接変更しない。
- 旧全体有効化チェックを隠しても、新規Token登録・明示的なEnabledオン時には内部ゲートを有効化する。従来無効だったプロジェクトを読み込んだだけでは有効化しない。
- 実Burp環境でのモーダル子ウィンドウの操作・スキャン通信試験は未実施。

---

## v0.12.0 Token Editor / Historyスコープ

- 専用Historyは既存Proxy Historyを読み取り、選択した通信の復号表示を一時的に生成する。元のHistoryやBurp Scannerの標準スコープを書き換えない。
- Token EditorのTake/Updateは、Protocol／Host or IP range（完全ホスト・サブドメイン・IPv4 CIDR）／Port／File（パスGlob）の一致を確認して実行する。手動で広いScopeを指定した場合は、意図しない値の反映が起こり得るため診断許可範囲に限定する。
- DecryptRuleとEncryptRuleは既存のAPIルールが指定する暗号対象位置だけを使用し、選択した鍵プロファイルで復号・再暗号化する。登録されていない鍵や暗号対象不明はエラーにする。
- TokenはHistory上の選択位置から正規表現の取得グループを生成し、値そのものを固定しない。複数マッチ・マッチなし・不正なJSONやヘッダーの場合は最終Scanner通信を送信しない。
- 取得値はScannerペイロードごとに分離して保持し、Resetは実行中の値を無効化する。Token Editorの削除やResetで前処理通信サンプルを一括削除することはない。
- 前処理通信は対象Scopeに一致したScanner送信直前に再実行する。副作用、並列レース、認証の無効化、再送信を伴うAPIを含む場合は、少数ペイロード・低並列数で確認する。
- Scope編集・Historyプレビューの実機GUI操作、8通信の前処理、暗号の混在、Intruder起点Scannerとの競合はローカルテストのみで、実Burpでの受入試験は未完了。

---

## v0.11.0 History選択型ルールの安全性

- 復号ビューは暗号ルールとHistoryサンプルから計算し、Proxy History自体は書き換えない。設定後は送信前の論理リクエストに正規表現置換を適用し、元の暗号ルールで再暗号化する。
- 選択範囲から生成した正規表現は、最初の1件にのみ一致し、同じ候補が複数あれば送信を遮断する。抽出はグループ1、置換はグループ1の領域だけを変更する。
- HeaderのHost、Content-Length、Transfer-Encodingなどの予約項目をGUI置換対象から除外。改行を含むヘッダー置換も送信遮断する。
- Historyのレスポンスサンプルは最大64KiB、Scanner対象リクエストサンプルも最大64KiBをプロジェクト設定に保存する。機微な値が含まれる場合があるため、Burpプロジェクトの機密管理が必要。
- 選択型GUIでは表現できない正規表現や非テキスト通信は詳細画面で設定する。実際のBurp上でUIのドラッグ選択・長文・複数通信・Scanner連動を検証する必要がある。

---

## v0.10.0 ビジュアル設定UI

- 編集用フォームは、既存の `WorkflowCatalog` / `WorkflowPlan` JSON形式へシリアライズしてから既存のバリデーションに通す。実行時のエンジン処理は変更しない。
- 別プロファイル・別通信への切替時に編集内容を反映。数値、パス、変数、ヘッダー、名前の検証失敗は適用時に報告して前の有効設定を保持。
- ワークフロープロファイルは原則無効状態で新規作成するため、編集中の仮設定は誤送信されない。
- JSONインポートは明示操作のみで、全設定を検証してからGUIに読み込む。旧版の設定も読み込める。
- 実際のBurpのSwingレンダリング・ユーザー操作・Scanner連動は引き続き未検証。ローカルSwing EDT/画面オフスクリーンテストを追加。

---

## v0.9.0 汎用ワークフローの脅威境界

- Intruder起点の有効なSTAGEと既存の暗号設定の組み合わせにのみ前処理を適用。スコープに一致するワークフローが0件なら従来のScanner動作を実施。複数件なら送信遮断。
- ワークフローは1回のScannerペイロードごとに変数を隔離。順序依存のある任意の前処理通信を実行後、元のScannerペイロードを保持して他のパラメータを変更。
- 前処理の別ホストは `allowedHosts` に登録が必要。応答コード想定外、未定義変数、曖昧な抽出値、ホスト書き換え、ヘッダー改行を検出して送信遮断。
- 同一ホストでも別ポート・別プロトコルを明示できる。これは操作者が許可範囲を管理する前提であり、PortSwiggerのターゲットScopeと同一の意味ではない。
- 保存されたワークフローのHTTPヘッダーや本文に認証情報が含まれる場合がある。鍵・IVと同じくプロジェクト情報の保護が必要。
- 前処理実行のタイミング／Burpのスキャンセッション処理やリダイレクト制御との相互作用は、公式APIコンパイルとモック環境だけでは確認できない。実Burpで要検証。

---

## v0.6.6 Scanner session handling

Scannerが生成するリクエストは、暗号化済みのままセッション用ヘッダーを付与しない。設定再適用で破棄されたRepeater用SEALEDトークンがScannerへ引き継がれた場合は、現在のAPIルールに一致することを確認し、トークンを除いて暗号化データとして再評価する。Intruderの平文STAGEはセッションが必要なので、無効なら引き続き送信を遮断する。送受信のFlight管理は復号用に維持。Scope末尾の`.`および復号失敗のHEXエラーは、この変更では解決を保証しない。

Scanner v0.6.5: Do not fabricate HTTP 502 on crypto decode failure; preserve actual wire response. Scanner-only Host header mutations and ciphertext-shaped fuzz bytes no longer trigger a local drop. Requests containing invalid plaintext/envelope structures may still be blocked. Real Burp integration and default insertion-point suppression are not verified.

# ReqResDecrypter 0.6.0 制約・検証

- `extensionData()` はプロジェクト単位の永続化に使用。鍵・IVもプロジェクトファイル内に保存するため共有・バックアップ時に注意。
- 変更対象: `AesBridgeExtension.java`、`BridgeUi.java`、ビルド設定・ドキュメント・回帰テスト。
- 設定を保存するのは適用・停止時のみ。未適用の編集は保存しない。
- `restoreProjectSettings` はJSON形式・プロファイル・有効なルールを検証してから適用。復元失敗はHTTP変換を有効にしない。
- 設定停止・拡張アンロード中のHTTP平文送信は防げない。旧版と同じ注意が必要。
- ローカルのJCE暗号化、HTTPハンドラー、Intruder、Scanner模擬、Swing UI、永続化のテストは成功。
- **公式Montoya APIでのビルドと実際のBurp Suite上での動作検証は未実施。** プレビューJARを正式導入前にテスト環境で確認すること。

## v0.6.3 Scanner応答修正

- 成功したActive Scanレスポンスは復号後のUTF-8のHTTPレスポンスを返す。
- Active Scanの復号失敗・送信応答ID不一致は本文空のHTTP 502を返す。これは暗号文を通常のHTTP本文として誤解析させないためで、Scannerがその判定を必ずスキップする保証ではない。
- 対象外リクエストやレスポンス暗号化なしのルールは変更しない。
- Proxyレスポンスは暗号文を維持。Passive Scanやベースレスポンスの自動復号は未対応。

## v0.6.4 Request mutation audit

- Previous adapter rewrote all HTTP headers and called `withPath` even when the path was unchanged.
- New adapter patches only actual path/body/header differences, with immutable Host/:authority and HTTP service.
- Intentional Scanner hostname fuzzing (including a terminal dot) is not normalized.
- Verified with local Montoya API signature fixtures, not Burp Suite itself.
## v0.7.3: Intruder-defined Scanner insertion points

- Only a valid, live, configuration-bound Intruder stage can authorize Scanner
  re-encryption of the staged plaintext. The original stage rule/profile is
  retained when Scanner mutates method/path; the actual TLS/host/port service
  must remain unchanged. This can probe different paths on the same host, so
  Burp Scanner's authorized scan scope remains the operator's responsibility.
- If the encrypted query/form field name disappears, a changed name+value can
  be recognized only if surrounding original query/form parameters are
  byte-identical and the field boundary is unambiguous. Its value is encrypted
  before send; ambiguous/multi-field relocation still fails closed.
- Removal of the sole target form/query field is treated as a no-payload probe;
  an unknown renamed field or unverified deletion is not silently forwarded.
- No automated change to Burp Scanner scope or to `https://test.com`; the
  origin of the observed Out of Scope item has not been reproduced.
- The Scanner/Intruder state machine still shares `outgoing()`; complete
  architectural isolation is outstanding. Local JCE and Montoya signature
  fixture tests do not establish behavior in a real Burp Scanner session.

---

