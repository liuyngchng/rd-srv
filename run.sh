#!/bin/bash
set -e

PORT="${1:-21006}"
ROOT="${2:-/tmp/share}"
DURATION="5h"

mkdir -p "$ROOT"

# 密码由 Go 程序自动生成并打印，这里不用管
exec timeout "$DURATION" ./app -port "$PORT" -root "$ROOT"
