# Burp標準Macroとの連携

ReqResDecrypter v0.15.10では、前処理通信の登録、順序、送信をBurp標準Macroに任せます。拡張の「ワークフロー」画面には、Tokenの取得元と反映先だけを登録します。

## 設定手順

BurpのSettings → Sessions → MacrosでMacroを作成し、実行したい順に通信を登録します。Session handling ruleは、RepeaterやIntruderなど対象ツールからそのMacroを実行するために設定します。ReqResDecrypter専用のBegin ActionやFinish Actionは必要ありません。

ReqResDecrypterの「ワークフロー」画面でAddを押し、Token Editorを開きます。

- Take Token Responseでは、Get RegexからHistoryを開き、Tokenの取得元を選びます。
- Update Token Responseでは、取得したTokenを反映する本文、HTTPヘッダー、URLの位置を選びます。
- 暗号化された箇所を扱う場合は、DecryptRuleとEncryptRuleに対応する暗号プロファイルを指定します。

Take Scopeに一致する通信のレスポンスが来ると、拡張は必要に応じて復号し、指定箇所の値をCurrentに保持します。その後、Update Scopeに一致するリクエストが来ると、保持中の値を指定箇所へ反映し、必要に応じて再暗号化して送信します。

Proxyの通信はTokenの自動取得・更新の対象にしません。Resetを押すと表示中の値は破棄され、以前の値は次の通信に使われません。
