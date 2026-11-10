#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/core-tests
find build/core-tests -type f -delete
find build/core-tests -depth -type d -empty ! -path build/core-tests -delete
find src/main/java -name '*.java' ! -name AesBridgeExtension.java > build/core-sources.txt
find src/test/java -name '*.java' >> build/core-sources.txt
if command -v javac >/dev/null 2>&1; then
    javac --release 17 -encoding UTF-8 -d build/core-tests @build/core-sources.txt
else
    java com.sun.tools.javac.Main --release 17 -encoding UTF-8 -d build/core-tests @build/core-sources.txt
fi
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.AdversarialRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.QueryIntruderRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.ScannerStagedEnvelopeRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.UiRegressionTest

java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.RulePriorityRegressionTest

java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.RuleOrderingUiRegressionTest

java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.ScannerStageRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.ScannerMutationsRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.ScannerBoundaryRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.LeanRegressionTest

java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.ScannerRoutingRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.ReapplyEditSessionRegressionTest
java -Djava.awt.headless=true -cp build/core-tests com.example.burpaes.ScannerNativePassThroughRegressionTest
