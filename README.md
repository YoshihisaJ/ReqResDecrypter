# ReqResDecrypter v0.15.11

**ReqResDecrypter** is a Burp Suite extension (Montoya API 2026.7) for inspecting, validating, and re-encrypting application-layer AES-protected HTTP requests and responses during **authorized web application security assessments and vulnerability triage**.

### Key Capabilities
- **Scoped Payload Decryption & Re-encryption:** Supports per-endpoint rules (Host, Path, Method, target parameter/body/header) and multiple AES profiles (CBC/ECB/CTR/CFB/GCM, configurable wire encodings, UTF-8 / Shift_JIS charsets).
- **Fail-Closed Safety Guards:** Prevents accidental transmission of unencrypted plaintext when configuration or session state changes (documented with regression tests in [SECURITY_AUDIT.md](SECURITY_AUDIT.md)).
- **Burp Tool & Macro Integration:** Enables plaintext inspection/editing in Repeater, insertion-point validation in Intruder/Scanner, and automated token extraction/update (`Take` / `Update`) with standard Burp Session Handling Macros ([WORKFLOW.md](WORKFLOW.md)).

> **Intended Use:** Built strictly for authorized security auditing, defensive vulnerability verification, and patch validation on systems you own or have explicit permission to test.

---

ReqResDecrypterは、Burp Suite上で暗号化されたAPIのリクエストとレスポンスを扱うためのMontoya拡張です。AESで暗号化された値をBurp内では平文として編集・診断し、送信前に再暗号化します。

## ビルド

JDKはAndroid Studio付属のJBRを使用します。

```bash
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
export PATH="$JAVA_HOME/bin:$PATH"
bash scripts/build-official.sh
```

生成物は`build/libs/ReqResDecrypter-0.15.11.jar`です。ビルドは公式Montoya API 2026.7に対して行われます。

## 基本設定

1. BurpのExtensionsからJARを読み込みます。
2. 「暗号設定」で鍵、IV、方式、文字コードを登録します。
3. 「APIルール」で対象Host、Path、Methodと暗号化箇所を指定します。
4. 「適用」を押します。処理を止める場合は「停止」を押します。

Repeater、Intruder、Scannerの暗号化・復号機能は、従来どおりAPIルールを基準に動作します。Proxy Historyには復号した通信を追加しません。

## Burp標準Macroとの連携

Tokenの取得と反映は、Take / Update Scopeに一致するMacro通信をHTTPハンドラーが自動処理します。詳しい設定は[WORKFLOW.md](WORKFLOW.md)を参照してください。

Macro通信は拡張から送信しません。識別用ヘッダーも追加しません。Token取得に失敗した場合は、前回値を使わず、対象リクエストを変更せずに送信処理へ戻します。
