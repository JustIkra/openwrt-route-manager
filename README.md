# OpenWrt Route Manager

`route-manager` generates a sing-box configuration for an existing AmneziaWG interface, a group of VLESS nodes, or both. The current CLI creates a local HTTP/SOCKS proxy configuration for `127.0.0.1:2080`. It leaves running services, system routes, DNS settings and firewall rules unchanged.

## Use an existing tunnel

Build the CLI from this directory with Go 1.26 or newer using `go build -o route-manager ./cmd/route-manager`. To send traffic for a domain and its subdomains through an existing device named `awg0`, save the following as `routes.json` in a private directory.

```json
{
  "version": 1,
  "interfaces": {"tunnel": "awg0"},
  "lists": {"video": {"file": "video.list"}},
  "rules": [{"list": "video", "via": "tunnel"}]
}
```

Put one domain per line in `video.list` next to `routes.json`. Use `video.example` for an offline preview. The first matching rule wins. Unmatched destinations go directly to the network.

```sh
./route-manager -config /path/to/routes.json
./route-manager -config /path/to/routes.json -out /path/to/sing-box.json
```

The first command previews the policy. The second runs `sing-box check` with a separately installed sing-box executable before replacing the output. Keep the output private because it can contain credentials. A successful check only confirms that sing-box accepts the configuration. The tunnel and its routes must already work on the router.

## License

[Apache License 2.0](LICENSE)
