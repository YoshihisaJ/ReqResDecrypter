#!/usr/bin/env bash
# JDK 21. Build fails rather than silently substituting local API fixtures.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v javac >/dev/null 2>&1; then
    javac() { java com.sun.tools.javac.Main "$@"; }
fi
if ! command -v jar >/dev/null 2>&1; then
    jar() { java sun.tools.jar.Main "$@"; }
fi
mkdir -p build/deps build/official-classes build/libs
# Never package class files left behind by a removed source file.
find build/official-classes -type f -delete
find build/official-classes -depth -type d -empty ! -path build/official-classes -delete
sdk="${1:-build/deps/montoya-api-2026.7.jar}"
if [[ ! -f "$sdk" ]]; then
    if [[ $# -gt 0 ]]; then echo "指定したSDK JARがありません: $sdk" >&2; exit 1; fi
    url='https://repo.maven.apache.org/maven2/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar'
    curl --fail --location --retry 2 "$url" --output "$sdk.part"
    mv "$sdk.part" "$sdk"
fi
jar tf "$sdk" > build/sdk-contents.txt
grep -Fxq 'burp/api/montoya/MontoyaApi.class' build/sdk-contents.txt || { echo 'Montoya API JARではありません' >&2; exit 1; }
find src/main/java -name '*.java' > build/official-sources.txt
javac --release 17 -Xlint:all -encoding UTF-8 -cp "$sdk" -d build/official-classes @build/official-sources.txt
printf 'Manifest-Version: 1.0\nMain-Class: com.example.burpaes.AesBridgeExtension\nImplementation-Version: 0.15.11\nBuild-API: Official Montoya 2026.7\n\n' > build/official-manifest.mf
jar --create --file build/libs/ReqResDecrypter-0.15.11.jar --manifest build/official-manifest.mf -C build/official-classes com
printf '\n作成: build/libs/ReqResDecrypter-0.15.11.jar\n実Burpでの受入検証はREADME.mdに従って実施してください。\n'
