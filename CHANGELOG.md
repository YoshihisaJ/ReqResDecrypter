# v0.15.11（ネイティブScanner探査をドロップせず診断させる）

- Burp Scannerの標準挿入位置（URL/本文パラメータ、パラメータ名、HTTPヘッダー）が暗号化対象の構造を壊す探査（対象パラメータの削除・改名・重複など）を送ったとき、これまでは暗号化できず送信を遮断（ドロップ）していた。ドロップするとScannerはその挿入位置を実際に撃てず、診断できない。本版では、**拡張の内部ヘッダーが一切付いていないネイティブScanner探査に限り、暗号化できない場合は元リクエストのまま転送**し、挿入位置の診断を維持する。
- `apply()`のヘッダ書き戻し失敗（`CB-HDR: ヘッダーの削除に失敗しました`）でも、ネイティブScanner探査なら元リクエストを素通しし、ヘッダー挿入位置の診断が落ちないようにした。
- 安全性: 素通しするのは内部ヘッダー皆無のネイティブ探査だけ。その経路でフィールドに入っているのは元の暗号文かScanner自身のペイロードのみで、ユーザの平文秘密はbaseリクエストの暗号文としてしか存在せず現れない。`STAGE`付き（拡張の挿入位置＝本文が平文テンプレート）は従来どおり遮断し、Repeater/Proxy/Intruderも従来どおり厳格に遮断する。転送時はflightを記録しないため応答も素通しになり、Scannerは本物のサーバ応答で診断する。
- 回帰テスト`ScannerNativePassThroughRegressionTest`を追加（削除/改名/重複の素通し、平文が出ないこと、非Scanner・停止中・staged平文の厳格遮断を検証）。
- 実Burpでの動作は未確認。特に`CB-HDR`書き戻しフォールバックはコアテスト対象外で、実機確認が必要。

# v0.15.10（平文編集の再送が設定再適用で暗号化できない問題を修正）

- 「平文編集」タブで値を編集して送信したときに出る`CB-EDIT: 編集内容を暗号化できません`を修正した。原因は、Apply・プロジェクト再オープン・ワークフロー編集などで設定を再適用すると、タブが保持していた設定スナップショットが別オブジェクトになり、暗号化入口が同一性比較で弾いていたこと。鍵・IV・方式・エンコード・文字コード・APIルール（順序含む）が同一なら、現在の設定で暗号化し直して送信できるようにした。
- 鍵やルールが実際に変わった場合、および拡張を停止している場合は、従来どおり`CB-CONFIG`で遮断する。古い設定で平文を暗号化して誤送信することはない。
- 暗号化失敗で送信を遮断したとき、Extensionsのエラーに本当の失敗理由をそのまま載せるようにした（`CB-EDIT: …: <理由>`）。編集タブの名称は「平文編集」であり、旧メッセージが案内していた「復号」タブはRepeaterには存在しない点も改めた。
- 実Burpでの動作は未確認。

# v0.15.9（ワークフロー編集後のセッション無効エラーを修正）

- ワークフローのEnabled / Add / Edit / Remove / Duplicate / Up / Downだけでは暗号設定を再適用しないようにし、開いているRepeater / Intruder / Scannerの通信が`CB-STAGE: セッションが無効です`で遮断されないようにした。暗号プロファイルやAPIルールの変更を含む場合は従来どおり再適用する。
- Repeaterや、そこから送ったIntruderに残った古い編集セッションのヘッダーは取り除き、各ツールの通常の送信として再評価する。暗号文形式の値はそのまま送り、平文はRepeaterでは暗号化し、Intruderでは遮断する。
- 拡張の右クリックから作ったIntruderの`STAGE`は平文を含むため遮断を維持し、エラーに「Intruderへ送信」からのやり直しを表示する。
- 送信遮断のログに送信元ツール名を表示する。
- 実Burpでの動作は未確認。

# v0.15.8（操作ボタンの高さを修正）

- 左側の操作ボタンが画面全体の高さまで引き伸ばされないようにし、通常の高さで左上へ縦配置した。

# v0.15.7（敵対的レビューと状態管理整理）

- 登録されていない旧Session handling actionと、その診断・Macro結果処理を削除した。
- Current表示とUpdateに使うToken値を同じ状態管理へまとめ、表示と実通信の不一致を解消した。
- Resetは選択したTokenだけを破棄し、Reset前に開始した遅いレスポンスから値が復活しないようにした。
- 新しいTake通信を開始した時点で古いTokenを無効化し、取得失敗時に以前の値を再利用しないようにした。
- 応答待ちのTake通信を4096件・10分に制限し、応答がない通信によるメモリ増加を抑えた。
- 未使用のScanner補助API、暗号判定メソッド、戻り値を削除し、公式APIビルドの警告を解消した。

# v0.15.6（ワークフロー操作ボタンの縦配置）

- Add / Edit / Remove / Duplicate / Reset / Up / Downを、ワークフロー一覧の左側へ縦一列で配置した。
- Historyの選択範囲から生成する正規表現を、`.{0,8192}?`ではなく`.*?`で表示するようにした。

# v0.15.5（Take / Update通信の自動処理）

- `Macro Begin`と`Token Take / Update`のSession handling actionを廃止し、実行開始・終了の設定を不要にした。
- Proxy以外のHTTP通信を監視し、Take Scopeに一致するレスポンスから値を自動取得する。
- Update Scopeに一致する後続リクエストの本文・HTTPヘッダー・URLを保持中の値で自動更新する。対象が暗号化されている場合は復号、置換、再暗号化を行う。
- `Current`には最後に取得できた値だけを表示し、設定変更やReset後の古い値は使用しない。

# v0.15.4（Macro途中のTake / Update）

- Session handling ruleに`ReqResDecrypter Macro Begin`を追加し、Beginと既存のFinish Actionの間で実行されるMacro通信を実行ごとに管理するようにした。
- 1通信目のレスポンスから取得したTokenを、後続通信の本文・HTTPヘッダー・URLへ送信前に反映する。
- HTTPメッセージに識別用ヘッダーは追加せず、並行実行のTokenをスレッドごとに分離する。
- ワークフロー画面にBegin、Take、Update、完了の到達状態を表示する。実Burpでのスレッド継続性と実通信は未確認。

# v0.15.3（Session actionの実行状態を表示）

- ワークフロー画面の上部に、Session handling actionの実行回数とBurpから渡されたMacro結果件数を表示するようにした。
- `Current`は従来どおり、実際に取得したToken値だけを表示する。
- Burp側のSession handling ruleでMacro実行後に拡張Actionを呼び出す設定と、Sessions tracerによる確認手順を明記した。

# v0.15.2（Burpエディタの割り込み例外を修正）

- Burpがリクエストエディタの変更状態をバックグラウンドから確認したとき、Swingの画面スレッドを同期的に待たないようにした。
- 編集中の平文はスレッド間で安全に参照できる形で保持し、`isModified()`と`getRequest()`から`invokeAndWait`を外した。
- GitHubの`error.txt`に記録された`InterruptedException`の呼び出し経路を修正した。Token取得の成否は、修正版をBurpで再実行した際の診断出力で判断する。

# v0.15.1（Token取得診断）

- Currentが空のままになる場合に、Session handling actionの未実行、停止状態、Macro結果0件、Take Scope不一致、抽出失敗をExtension Outputで区別できるようにした。
- Token値そのものはログへ出さず、Macro件数と対象URL、設定したScopeだけを表示する。

# v0.15.0（Burp標準Macro連携）

- 拡張自身が前処理通信を送る旧ワークフローを削除し、MontoyaのSession handling actionを登録した。
- Macro結果から取得したTokenを、そのMacro実行のローカル状態だけを使って最終リクエストへ反映するようにした。
- Token取得・更新に失敗した場合は前回値を使わず、元のリクエストを変更しない。
- ワークフロー画面をEnabled / Name / CurrentとAdd / Edit / Remove / Duplicate / Reset / Up / Downへ整理した。
- Currentを保存対象から外し、Reset後に実行中の古い処理から値が戻らないようにした。
- 旧`workflow.tokenRules`を移行し、壊れたワークフローが暗号設定の復元を妨げないようにした。
- APIルールとToken Scopeのホスト照合で末尾ドットを正規化した。
- バージョンを0.15.0へ更新し、公式Montoya API 2026.7でビルドした。

# v0.12.3（Proxy Historyの色とNotesを専用Historyへ引き継ぐ）

- Proxyの元の通信からMontoya AnnotationsのHighlightColorとNotesを読み取り、専用Historyと旧History Pickerの両方で表示。通信番号#・Host・Method・URL・Status・Length・MIME・Notesを持つProxy History寄りの一覧へ変更。
- ハイライトされた通信は行全体を色付けし、選択中も#列に元の色を保持。並べ替え・Filter中もHistory IDではなくモデル行の通信と色を対応付ける。
- 「ハイライトのみ」のFilterを追加。Notes内の文字列も検索対象。更新ボタンでBurp上の最新ハイライト・Notesを再取得。
- ハイライト色とNotesは表示用のメタデータ。Burp Proxy History上の元の通信や注釈は書き換えない。
- GUIの表示色と選択状態、Montoyaアダプタの注釈読取を回帰試験。実Burp画面での目視・操作確認は未実施。

---

# v0.12.2（旧設定バーを隠し、専用HistoryにFilterを追加）

- メイン画面上部に残っていた「設定セット／新規／複製／削除／詳細」を撤去。設定セット管理は「詳細」画面に移し、通常画面はToken Editorのルール一覧と操作ボタンを表示。
- 専用Historyウィンドウと旧History Pickerの双方にScope内のみ／Host／Method／Status／文字列検索を追加。Burp Target Scopeの判定を通信ごとに取得し、Filterの変更・History更新で一覧を再計算。
- Scopeフィルタは表示のための補助機能であり、許可範囲や再送可否の制御ではない。既存の許可ホストチェックと範囲管理は維持。
- GUI構造とHistoryのフィルタ条件をローカル回帰テストで検証。実Burpでの画面表示・通信試験は未実施。

---

# v0.12.1（編集画面を独立ウィンドウに分離）

- Token Editor、Scope Editor、専用Historyをそれぞれ独立したモーダルウィンドウに変更。ScopeのGet RegexはHistoryウィンドウを開き、選択後はScopeに戻る。前処理通信のHistoryもToken Editorから別ウィンドウで開く。
- 旧「前処理を有効にする」チェックをメイン画面から削除。Tokenルールの登録・Enabledオン時に内部ゲートを有効化し、全Tokenルールが無効になればToken専用の前処理通信も停止。既存の無効設定を読み込むだけで勝手に送信開始しない。
- UIの独立ウィンドウ構造と旧チェック非表示を回帰テストで検査。実BurpでのGUI受入試験は未実施。

---

# v0.12.0（Token Editor / Scope Editor / 専用Historyタブ）

- ワークフローの主画面をToken Editor行だけの一覧に変更。Add/Edit/Remove/Duplicate/Reset/Up/DownをToken単位で操作。元の詳細エディタは「詳細」に移動。
- Add → Token Editor → Take Token Response / Update Token ResponseのAdd/Edit/Remove → Scope Editor → Get Regex → Historyの3タブ遷移を実装。
- 専用History一覧で復号したResponseまたはRequestの値をドラッグし、Protocol、Host or IP range、Port、File、Token（グループ1正規表現）を自動生成。Proxy Historyの右クリック操作は不要。
- 1つのToken Editorに複数の取得元スコープと更新先スコープを登録可能。取得した変数を後続の平文API・暗号化API・最終Scannerリクエストに適用。
- DecryptRule/EncryptRuleを登録済み暗号プロファイルから選択。APIルールの暗号対象位置を使用し、トークン値だけ変更して再暗号化。
- 前処理通信をHistoryから複数選択して登録。トークンを扱わない中間APIも取り込み、History時刻順に実行。最終Scanner対象のHistoryサンプルを前処理として自動再送しない。
- Resetは既存のToken Editor設定を消さず、進行中の取得値を無効化。正規表現・CIDR・対象外ホスト等は検証。プロジェクト保存・旧形式の詳細設定を維持。
- 公式Montoya API 2026.7でビルド。ローカル回帰試験でHistory→前処理→抽出→置換→再暗号化を検証。実Burp上のUI操作・Scanner通信試験は未実施。

---

# v0.11.0（History選択ベースのルールUI）

- Message Handling Rules風のルール一覧（Enabled / Description / RuleType / Current）と左側操作ボタンに変更。詳細フォーム・JSONは必要なときだけ開く。
- Addは新規ルール作成、Editは選択済みルールの修正を行う。抽出・置換対象がJSON文字列の場合、転記する値の引用符やバックスラッシュを適切にエスケープする。
- HistoryのRequest/Responseを取り込み、暗号ルールに従って復号ビューを生成。ドラッグした値から正規表現の抽出グループを生成する。
- 変数名は自動採番。後続RequestやScanner対象のドラッグ位置を選び、変数を選択するだけで正規表現置換を作成。
- URLパス／クエリ、HTTPヘッダー、本文への選択置換に対応。暗号化済み通信は論理的に復号して置換後に再暗号化。
- HistoryからScanner対象を設定した場合、ホスト・メソッド・パスを自動取得。選択した別ホストの前処理通信は許可リストに追加。
- ルール行の有効／無効切替、複製、削除、通信順Up/Down、Import/Exportを追加。旧バージョンの詳細設定も維持。
- 公式SDKビルドとローカル回帰試験を実施。実Burpでの通信試験は未実施。

---

# v0.10.0（汎用前処理のGUI設定）

- JSON手書きを必須にせず、名前付きワークフローの作成、複製、削除、有効化をGUI化。
- 対象APIのホスト／メソッド／パスをフォームから指定。パスは完全一致・先頭一致・正規表現を選択できる。
- 前処理通信の追加・順序変更、リクエスト内容、抽出元、反映先、最終Scannerパラメータの設定を表とフォームで実装。
- 抽出済みの変数を後続通信と最終Scannerの反映先へ、候補一覧から挿入する操作を追加。
- Proxy Historyから通信を取り込む既存操作をGUIと連携。従来のJSON形式およびプロジェクト保存との互換性を維持。
- JSONのコピー／読み込み機能は上級者向けに残し、通常操作ではJSONの編集不要。
- GUIから2通信の連携・複数プロファイル・並べ替え・旧形式の復元を行う回帰テストを追加。
- Burp実機での動作検証は引き続き未実施。

---

# v0.9.0（Intruder起点Scanner向け汎用前処理ワークフロー）

- 通信数・対象APIを固定しない前処理ステップのJSON設定を追加。暗号化APIと平文APIを混在させられる。
- JSON Pointer、HTTPヘッダー、Cookie、Locationパス、クエリ、正規表現から値を抽出し、後続の通信または最終Scannerリクエストに反映。
- 元のスキャン対象APIのパスパラメータ・ヘッダー・Cookie・復号済みJSONからの初期変数抽出に対応。
- 複数の名前付きワークフロープロファイルを設定し、元のAPIホスト・メソッド・パスで適用対象を判定。
- Proxy Historyの右クリックから通信テンプレートを取り込む機能を追加。既存の単一タブ内に設定ページを追加。
- 既存の暗号APIルールを流用し、リクエスト暗号化・レスポンス復号・Scannerのペイロード維持を実装。
- 前処理の失敗や未定義変数、スコープ不一致、重複するワークフローの適用は送信遮断。
- プロジェクト保存・復元、ローカル回帰テスト、**公式Montoya API 2026.7でのコンパイル成功**。
- Burp実機での前処理とScanner連動試験は未実施。BurpのOut of Scope判定やProxy Historyの平文化は未変更。

---

# v0.7.3（Intruder-defined Scanner位置のルーティング）

- Scannerが挿入位置を改変したとき、セッションの元の暗号プロファイルを優先。
  変更されたパス／HTTPメソッドでAPIルールを再選択しない。通信先の変更は遮断。
- 前後が不変のQuery/Formフィールドは、名前と値が一緒に変更されても対象を特定し再暗号化。
- 対象フィールドのみの完全削除（単独パラメータを含む）を確認して送信できるようにした。
- 不明瞭な複数パラメータ変更、重複した暗号化対象、別サービスへの変更は引き続き遮断。
- ScannerをIntruderから使う既存の送信経路を修正したもので、完全な経路分離ではない。
- `https://test.com` のOut of ScopeはBurp側で判定されるため未修正。
- JCE／モックMontoya APIの回帰試験は成功。Burp実機と公式SDKでの検証は未実施。

---

# v0.7.2（Scannerのパラメータ削除）

- Scannerが暗号化対象のクエリ／フォームパラメータを完全削除した場合、残りのパラメータが元の値と一致し、ステージング平文が残らない場合に限って通信を許可。
- 不明な名前変更・平文の残存・別APIルールへの変更は遮断を維持。
- ScannerとIntruderの複数の送信経路を一本化・全面改修したものではない。
- `test.com.` のOut Of Scopeは未修正。
- UI、保存、暗号方式は変更なし。

実機Burp統合試験は未実施。配布用JARはローカルMontoya署名フィクスチャでコンパイルした検証用。
