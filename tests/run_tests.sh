#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
g++ -std=c++17 -Wall -Wextra -Wpedantic -Iinclude \
  tests/unit_tests.cpp src/PathMapper.cpp src/CorrelationEngine.cpp src/WinCompat.cpp src/SaclManager.cpp \
  -o /tmp/efc_unit_tests
/tmp/efc_unit_tests
rm -f /tmp/efc_unit_tests
