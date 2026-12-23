# Scepter 面板

Scepter 的网页管理面板：切换分组和出站模式、测试延迟、查看连接、日志和流量。通过
[Control API](../docs/design/control-api.md) 管理运行中的内核。设计见 [docs/design/panel.md](../docs/design/panel.md)。

## 开发

```bash
pnpm install
pnpm dev      # http://127.0.0.1:5173
pnpm lint
pnpm test
pnpm build    # 结果在 dist/
```

内核的配置里要允许开发服务器的来源：

```yaml
control-api:
  listen: 127.0.0.1:9090
  secret: "至少 16 个字符的随机串"
  allowed-origins: ["http://127.0.0.1:5173"]
```

## 部署

`dist/` 是静态文件，放在哪个路径下都能用。把面板的来源（如 `http://192.168.1.1:8080`）写进内核的 `allowed-origins`；
或者用反向代理把面板和 `/v1` 放在同一个来源下，这样不用配。
