#!/bin/bash
set -e

# 纯静态编译 + garble 混淆（去除函数名/包路径符号、加密字符串、去掉 Go 版本特征）
GARBLE="${GARBLE:-$HOME/go/bin/garble}"
if [ ! -x "$GARBLE" ]; then
  echo "installing garble..."
  go install mvdan.cc/garble@v0.14.2
fi

# 生成 TLS 自签名证书（已存在则直接复用），供 go:embed 打包进二进制
if [ ! -f cert.pem ] || [ ! -f key.pem ]; then
  echo "generating self-signed TLS certificate..."
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
    -keyout key.pem -out cert.pem -days 3650 \
    -subj "/CN=rd-share" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
fi

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GARBLE" -literals -tiny build -o rd-srv-linux-amd64 app.go

rm -f rd-srv-linux.*.tar.gz
tar -czf "rd-srv-linux.$(date +%Y%m%d%H%M%S).tar.gz" rd-srv-linux-amd64

echo "build OK: rd-srv-linux-amd64"
