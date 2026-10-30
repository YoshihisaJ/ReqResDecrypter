# ReqResDecrypter 要件一覧（最新版・2026-10-30 受領）

以上を最新版の要件として扱い、今後は撤回された旧実装を勝手に復活させない。

## 1. 基本方針
- 拡張名は ReqResDecrypter。
- Burp Suite用の拡張機能として実装。
- UIは日本語を基本とし、操作名は必要に応じて英語を使用。
- 通常の通信は暗号化されたままサーバーへ送信。
- 診断担当者は可能な限り復号されたデータを操作できる。
- 暗号化APIと非暗号化APIを混在して扱える。
- 特定の案件・API構造に依存しない汎用ツールにする。
- 設定はBurpのプロジェクト単位で保存・復元。
- 不要な機能、説明文、余計なタブは追加しない。

## 2. 暗号化・復号機能
| 項目 | 要件 |
| --- | --- |
| AES/CBC/PKCS7Padding | 対応必須 |
| AES/CBC/PKCS5Padding | 対応 |
| AES/ECB/PKCS5Padding | 対応 |
| 鍵・IV | プロファイルごとに設定 |
| 暗号文形式 | IVのHEX.暗号文のHEX |
| 長い暗号文 | 省略・切断せず復号 |
| 文字コード | UTF-8、Shift_JISなどを選択 |
| 対象API | Host・Path・Methodなどで指定 |
| 対象パラメータ | APIごとに指定 |
| Decoder | 平文→暗号文、暗号文→平文 |

暗号プロファイルは複数登録でき、APIによって使用する暗号方式が異なる場合にも対応する。暗号化不要な通信は、そのまま扱う。

## 3. Burp各機能との連携
| 機能 | 必要な動作 |
| --- | --- |
| Repeater | 平文を表示・編集し、送信直前に再暗号化 |
| Intruder | 平文に対してInsertion Pointを指定し、ペイロードを再暗号化 |
| Scanner | 平文上のInsertion Pointを診断し、暗号文として送信 |
| Response | 復号した内容を診断・判定に使用 |
| Decoder | 双方向変換 |
| Proxy History | 元の通信を保持。復号した通信を無理に登録しない |

Loggerで復号表示できない問題も、以前からの改善対象。

Scannerの対象範囲: Intruder → Scan defined insertion points から起動するScannerのみ対応すればよい。
- Crawler連携は不要。
- Scannerのペイロードを壊さない。
- Scannerが生成した変更を適切に暗号化する。
- 元のHTTPリクエストの不要な部分を書き換えない。
- Scannerのレスポンス判定には復号結果を利用する。

## 4. Burp標準Macroとの連携（最重要）
- Burp標準Macro: 前処理APIの実行・通信順序を管理
- ReqResDecrypter: Response復号 → Token抽出（Take） → Request更新（Update） → 再暗号化
- Burp Scanner: 最新のTokenとScannerのペイロードで診断

必須動作
- 前処理通信の登録・送信・順序管理はBurp標準Macroが担当。
- ExtenderがMacro用通信を独自に再送しない。
- Macro途中のレスポンスからTokenを取得できる。
- 取得したTokenを同じMacroの後続リクエストに反映できる。
- 暗号化された中間APIでも、復号→置換→再暗号化を行える。
- 最終的なScannerリクエストにも最新のTokenを反映する。
- 8通信程度、あるいはそれ以上の多段階処理にも対応。
- 途中に暗号化されていない通信が混在しても動作する。
- JSONだけでなくURLパスパラメータなどからも値を取得できる。
- 案件ごとに異なるAPI・Token構造に対応する。

余計なHTTPヘッダーをMacro通信に追加する方式は禁止。識別や状態管理は拡張内部で行い、複数実行時にTokenを取り違えないことも要件。

## 5. ワークフロー画面
一覧の列: Enabled / Name / Current（例: Login Token, Session Token, CSRF Token）
- Enabled：ワークフローの有効・無効
- Name：ワークフロー名
- Current：実行時に取得した現在のToken値。ルールを設定しただけでは空欄。実際に値を取得して初めて表示する。設定内容の要約は表示しない。

| ボタン | 動作 |
| --- | --- |
| Add | ワークフロー追加 |
| Edit | 選択したワークフローを編集 |
| Remove | 削除 |
| Duplicate | 複製 |
| Reset | 現在保持しているTokenを初期化 |
| Up / Down | ワークフローの順番を変更 |

Description ではなく Name、RuleType は1種類しかないため不要。

## 6. Token Editor（別ウィンドウ）
ワークフローのAdd/Editで開く。
- Take Token Response：取得元を複数設定可能（Add / Edit / Remove）。
- DecryptRule：既存の暗号設定プロファイルから選択。
- Update Token Response：更新先を複数設定可能（Add / Edit / Remove）。
- EncryptRule：既存の暗号設定プロファイルから選択。

## 7. Scope Editor（別ウィンドウ）
Take/UpdateのAdd/Editから開く。
| 項目 | 内容 |
| --- | --- |
| Protocol | HTTP / HTTPS |
| Host or IP range | ホスト・IP |
| Port | ポート |
| File | 対象パス |
| Token | 抽出・置換する値の正規表現 |
| Get Regex | 専用Historyを開く |

基本的にこれらを手入力させない。Get RegexでHistoryを開き、通信とToken部分をドラッグ選択するだけで、Scope Editorの必要項目を自動入力する。

## 8. 専用History（別ウィンドウ）
Proxy Historyの右クリックを起点とする方式ではなく、ReqResDecrypter内部に独立したHistoryウィンドウを用意する。
1. Get Regexをクリック。
2. History一覧から通信を選択。
3. RequestまたはResponseを表示。
4. 必要な値をドラッグしてハイライト。
5. OKでScope Editorへ反映。

暗号化通信なら復号結果を表示し、非暗号化通信ならそのまま表示する。
- Proxy Historyに近い列構成・操作感。
- Burp側で付けたハイライト色を反映。Notesも反映。色を付けていない通信には色を付けない。
- ハイライトのみ表示。BurpのScope内のみ表示。Host、Method、Statusで絞り込み。文字列検索・更新。
- ソート・フィルタ後もハイライトが正しい通信に対応する。

Request/Responseの表記は、Request と Response のみ。「（復号）」などは付けない。

## 9. UI全体の設計方針
- Extenderのメインタブは1つ。
- Token Editor、Scope Editor、Historyはそれぞれ独立したウィンドウ。
- 操作に必要な項目のみ表示。
- 長い説明文・フッター・不要なデバッグ文は削除。
- JSONや正規表現の手入力を通常操作として要求しない。
- History選択とドラッグを主体にした操作にする。
- 見た目だけでなく、設定したルールが実際のMacro処理に反映される。

## 10. 明確に不要・撤回された機能
| 不要なもの | 理由 |
| --- | --- |
| Extender独自の前処理通信送信 | Burp標準Macroが担当 |
| 手動で追加する識別用HTTPヘッダー | 最新指示で禁止 |
| JSON手入力のワークフロー設定 | GUI操作に置き換える |
| 旧設定セット管理バー | 不要 |
| 旧「詳細」画面 | 不要 |
| RuleType列 | ルール種類が1つだけ |
| Description列 | Nameへ変更 |
| Import / Exportの旧設定UI | 今の運用では不要 |
| 「前処理を有効にする」の旧チェック | 新しいワークフロー管理と重複 |
| 手動Intruder用の別タブ | 不要 |
| Proxy Historyへの復号通信の追加 | 必須ではない |
| Crawler対応 | 今回は不要 |
| 余計な説明・確認メッセージ | UIを複雑にする |

## 11. 品質・安全性・敵対的レビュー
- 平文が意図せずサーバーへ送信されないこと。
- ScannerのペイロードをToken更新で破壊しないこと。
- Macro途中のTokenが後続通信に正しく引き継がれること。
- 別Macro実行のTokenが混入しないこと。
- Token取得失敗時に古い値や誤った値を使用しないこと。
- GETのクエリが意図せずBodyに移動しないこと。
- URLエンコードや日本語文字コードで値が破損しないこと。
- 復号不能な平文レスポンス・エラーレスポンスを不適切に復号しないこと。
- CB-RULE、CB-INTRUDER、NetworkErrorなどの既知問題が再発しないこと。
- 末尾ドット付きホスト（例：test.com.）によるOut of Scopeを切り分けること。
- Currentの値がReset後に復活しないこと。
- プロジェクト復元で設定が破損しないこと。
- UIの表示、実通信、Scannerの診断結果まで一連の動作を確認すること。

自動テストだけでなく、Burp実機での統合テストと敵対的レビューが必要。

## 12. 受領時点の実装状況
| 対象 | 状態 |
| --- | --- |
| v0.12.3のソース・JAR | 保存済み |
| v0.14.0のソース・JAR | 回収できていない |
| 標準Macroの途中でTake → Update | 完成を確認できていない |
| 識別用ヘッダー不要のMacro連携 | 未実装・未検証 |
| 最新要件に基づくGUI | 最終実機検証なし |

最も重要なのは、Burp標準Macroで通信を実行しながら、ReqResDecrypterが同じMacroの途中に介入して、暗号化データのTake → Updateを行うこと。ここが動かなければ、どれだけGUIが整っていても今回の要件は満たせない。
