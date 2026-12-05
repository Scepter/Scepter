# 嗅探的测试样本

- `rfc9001-client-initial.hex`：RFC 9001 附录 A.2 的客户端 Initial（加密后，1200 字节，SNI `example.com`）。
- `chromeNNN-quic-initials.bin`：Chrome NNN 发出的头三个 UDP 数据报，首尾相接（每个 1250 字节），连的是 `probe.test`。
  ClientHello 带 ML-KEM，一个包装不下。

重新捕获 Chrome 的：本机起一个 UDP 监听（端口随便），把收到的头几个数据报存下来，然后

```sh
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new \
  --user-data-dir="$(mktemp -d)" \
  --host-resolver-rules="MAP probe.test:443 127.0.0.1:端口" \
  --origin-to-force-quic-on=probe.test:443 --enable-quic https://probe.test/
```

监听不回包，Chrome 会重传几次，头三个够用。
