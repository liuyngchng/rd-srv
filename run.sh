#!/bin/bash
set -e

PORT="${1:-21006}"
ROOT="${2:-/tmp/share}"
DURATION="5h"

mkdir -p "$ROOT"

# 密码由 Go 程序自动生成并打印，这里不用管
echo "启动后请查看下方日志获取密码及使用示例"
exec ./app-linux-amd64 -port "$PORT" -root "$ROOT" -duration "$DURATION" -clean
