# Burp標準Macroとの連携

ReqResDecrypter v0.15.4では、前処理通信の登録、順序、送信をBurp標準Macroに任せます。拡張の「ワークフロー」画面には、レスポンスなどから取得するTokenと、後続リクエストで更新する場所を登録します。

## 設定手順

まず、BurpのSettings → Sessions → MacrosでMacroを作成します。複数の通信が必要な場合は、実行したい順にMacroへ登録してください。

次に、Settings → Sessions → Session handling rulesでルールを作ります。対象ツールはRepeaterとIntruderを選び、必要に応じてScannerを含めます。Proxyは対象に含めません。URL Scopeは、最初の確認ではInclude all URLsにします。

ルールのActionは次の順に並べます。

1. Invoke a Burp extensionから`ReqResDecrypter Macro Begin`を選ぶ。
2. Run a macroで対象Macroを実行する。
3. `ReqResDecrypter Token Take / Update`を呼び出す。Macro設定内に「After running the macro, invoke a Burp extension action handler」があるBurpではそこで選び、ない場合はRun a macroの直後にInvoke a Burp extensionを追加する。

BeginからFinishまでのTokenはMacro実行ごとに分離されます。1通信目のレスポンスがTake Scopeに一致すると値を取得し、2通信目以降がUpdate Scopeに一致すると、本文・HTTPヘッダー・URLの対象部分を送信前に更新します。

送信後、ワークフロー画面上部が`Session action: 未実行`のままなら、拡張のToken処理まで届いていません。`Macro途中処理: 完了（Take 1件 / Update 1件）`のように表示されれば、Macro途中の取得と更新を拡張が実行できています。0件の場合はSessions tracerとTake / Update Scopeを確認します。

ReqResDecrypterの「ワークフロー」画面ではAddを押し、Token Editorを開きます。

- Take Token Responseでは、Get RegexからHistoryを開き、Tokenの取得元を選びます。
- Update Token Responseでは、同じ手順で最終リクエストの更新先を選びます。
- 暗号化された箇所を扱う場合は、DecryptRuleとEncryptRuleに対応する暗号プロファイルを指定します。

保存すると設定はすぐに反映され、Burpプロジェクトへ保存されます。Currentには、Macro実行中に実際に取得できた値だけが表示されます。Resetを押すと表示中の値を破棄し、実行中だった古い処理から値が戻らないようにします。

## 公開API上の制約

MontoyaのSession handling actionが受け取るMacro通信は、すでに実行が終わった結果です。そのため、拡張のTokenルールだけでMacro途中のリクエストを書き換えることはできません。途中通信で値を引き継ぐ必要がある場合は、Burp Macro側の「Derive from prior response」も設定してください。Macro完了後の最終リクエストには、拡張がその回のMacro結果を解析し、必要なら復号したうえでTokenを反映します。

Macro途中の通信が通常のHTTP handlerを通り、Burp Macro側から復号済みレスポンスとして見えるかどうかは、公式API資料だけでは確認できません。暗号化された途中レスポンスから「Derive from prior response」を行う構成は、Burp Community版のSessions tracerと実通信で確認してください。

この制約は、Burp実機のSessions tracerでも確認してください。拡張がMacro途中のUpdate対象を検出した場合は、Outputへ一度だけ案内を出します。
