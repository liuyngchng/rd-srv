#!/bin/bash
set -e

# 纯静态编译 + garble 混淆（去除函数名/包路径符号、加密字符串、去掉 Go 版本特征）
# 需要先安装 garble: go install mvdan.cc/garble@v0.14.2
GARBLE="${GARBLE:-$HOME/go/bin/garble}"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GARBLE" -literals -tiny build -o app-linux-amd64 app.go

tar -cf app-linux-amd64.tar app-linux-amd64

echo "build OK: app-linux-amd64"
