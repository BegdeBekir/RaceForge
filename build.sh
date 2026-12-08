#!/usr/bin/env bash
# Builds RaceForge.jar: downloads the Burp Montoya API (compile-only), compiles, runs the self-tests and packages the extension.
# Usage: ./build.sh            (SKIP_TESTS=1 ./build.sh to skip the tests)
set -euo pipefail
cd "$(dirname "$0")"

NAME="RaceForge"
TEST_CLASS="io.github.begdebekir.burp.raceforge.SelfTest"
API_VERSION="2026.7"
API_JAR="lib/montoya-api-$API_VERSION.jar"
API_URL="https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/$API_VERSION/montoya-api-$API_VERSION.jar"

command -v javac >/dev/null || { echo "javac not found - install a JDK 17 or newer" >&2; exit 1; }
SEP=":"; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=";" ;; esac

mkdir -p lib build
if [ ! -f "$API_JAR" ]; then
  echo "[*] Downloading Montoya API $API_VERSION"
  curl -fsSL --retry 6 --retry-delay 10 --retry-all-errors -o "$API_JAR" "$API_URL"
fi

rm -rf build/classes build/test-classes
echo "[*] Compiling"
find src/main/java -name '*.java' > build/sources.txt
javac --release 17 -encoding UTF-8 -nowarn -d build/classes -cp "$API_JAR" @build/sources.txt

if [ "${SKIP_TESTS:-0}" != "1" ]; then
  echo "[*] Running self-tests"
  find src/test/java -name '*.java' > build/test-sources.txt
  javac --release 17 -encoding UTF-8 -nowarn -d build/test-classes -cp "$API_JAR$SEP""build/classes" @build/test-sources.txt
  java -cp "$API_JAR$SEP""build/classes$SEP""build/test-classes" "$TEST_CLASS"
fi

echo "[*] Packaging"
jar --create --file "build/$NAME.jar" -C build/classes .
echo "[+] Built build/$NAME.jar - load it in Burp: Extensions > Installed > Add > Java"
