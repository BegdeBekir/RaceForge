# Builds RaceForge.jar on Windows: downloads the Burp Montoya API (compile-only), compiles, runs the self-tests and packages the extension.
# Usage: .\build.ps1            (.\build.ps1 -SkipTests to skip the tests)
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$Name = 'RaceForge'
$TestClass = 'io.github.begdebekir.burp.raceforge.SelfTest'
$ApiVersion = '2026.7'
$ApiJar = "lib/montoya-api-$ApiVersion.jar"
$ApiUrl = "https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/$ApiVersion/montoya-api-$ApiVersion.jar"

if (-not (Get-Command javac -ErrorAction SilentlyContinue)) { throw 'javac not found - install a JDK 17 or newer and add it to PATH' }
New-Item -ItemType Directory -Force lib, build | Out-Null
if (-not (Test-Path $ApiJar)) {
    Write-Host "[*] Downloading Montoya API $ApiVersion"
    Invoke-WebRequest -UseBasicParsing -Uri $ApiUrl -OutFile $ApiJar
}

Remove-Item -Recurse -Force build/classes, build/test-classes -ErrorAction SilentlyContinue
Write-Host '[*] Compiling'
Get-ChildItem -Recurse src/main/java -Filter *.java | ForEach-Object { '"' + $_.FullName.Replace('\', '/') + '"' } | Set-Content -Encoding ascii build/sources.txt
& javac --release 17 -encoding UTF-8 -nowarn -d build/classes -cp $ApiJar '@build/sources.txt'
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed' }

if (-not $SkipTests) {
    Write-Host '[*] Running self-tests'
    Get-ChildItem -Recurse src/test/java -Filter *.java | ForEach-Object { '"' + $_.FullName.Replace('\', '/') + '"' } | Set-Content -Encoding ascii build/test-sources.txt
    & javac --release 17 -encoding UTF-8 -nowarn -d build/test-classes -cp "$ApiJar;build/classes" '@build/test-sources.txt'
    if ($LASTEXITCODE -ne 0) { throw 'Test compilation failed' }
    & java -cp "$ApiJar;build/classes;build/test-classes" $TestClass
    if ($LASTEXITCODE -ne 0) { throw 'Self-tests failed' }
}

Write-Host '[*] Packaging'
& jar --create --file "build/$Name.jar" -C build/classes .
if ($LASTEXITCODE -ne 0) { throw 'jar failed' }
Write-Host "[+] Built build/$Name.jar - load it in Burp: Extensions > Installed > Add > Java"
