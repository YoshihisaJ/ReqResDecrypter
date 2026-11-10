param([string]$MontoyaJar = "")
$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
try {
    New-Item -ItemType Directory -Force -Path "build/deps","build/official-classes","build/libs" | Out-Null
    Get-ChildItem "build/official-classes" -Force | Remove-Item -Recurse -Force
    if (-not $MontoyaJar) {
        $MontoyaJar = Join-Path (Get-Location) "build/deps/montoya-api-2026.7.jar"
        if (-not (Test-Path -LiteralPath $MontoyaJar)) {
            $Url = "https://repo.maven.apache.org/maven2/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar"
            Invoke-WebRequest -Uri $Url -OutFile "$MontoyaJar.part"
            Move-Item -LiteralPath "$MontoyaJar.part" -Destination $MontoyaJar
        }
    }
    if (-not (Test-Path -LiteralPath $MontoyaJar)) { throw "Montoya API JARがありません: $MontoyaJar" }
    $Contents = & jar tf $MontoyaJar
    if ($LASTEXITCODE -ne 0 -or -not ($Contents -contains "burp/api/montoya/MontoyaApi.class")) { throw "Montoya API JARを確認できません" }
    $Sources = @(Get-ChildItem -Path "src/main/java" -Filter *.java -Recurse | ForEach-Object { $_.FullName })
    & javac --release 17 -Xlint:all -encoding UTF-8 -cp $MontoyaJar -d "build/official-classes" @Sources
    if ($LASTEXITCODE -ne 0) { throw "公式APIでのコンパイルに失敗しました。JDK 21とエラーを確認してください。" }
    $Manifest = "Manifest-Version: 1.0`nMain-Class: com.example.burpaes.AesBridgeExtension`nImplementation-Version: 0.15.11`nBuild-API: Official Montoya 2026.7`n`n"
    [IO.File]::WriteAllText((Join-Path (Get-Location) "build/official-manifest.mf"), $Manifest, [Text.Encoding]::ASCII)
    & jar --create --file "build/libs/ReqResDecrypter-0.15.11.jar" --manifest "build/official-manifest.mf" -C "build/official-classes" com
    if ($LASTEXITCODE -ne 0) { throw "JAR作成に失敗しました" }
    Write-Output "作成: build/libs/ReqResDecrypter-0.15.11.jar"
    Write-Output "実Burpでの受入検証はREADME.mdに従って実施してください。"
} finally { Pop-Location }
