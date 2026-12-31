# Free V2Ray Config Tester

Automatically fetches public V2Ray configs listed in `sources.txt`, rewrites TLS SNI to `youtube.com`, tests real HTTP connectivity through `sing-box`, labels working nodes by IP country code (`SG`, `US`, etc.), and publishes subscription files sorted by latency.

## Subscription Links

Replace `<YOUR_USERNAME>` and `<YOUR_REPO>`:

- **Plain (`working.txt`):**
  `https://raw.githubusercontent.com/<YOUR_USERNAME>/<YOUR_REPO>/main/working.txt`
- **Base64 (`working-base64.txt`):**
  `https://raw.githubusercontent.com/<YOUR_USERNAME>/<YOUR_REPO>/main/working-base64.txt`

## Configuration (Workflow Env Vars)

| Variable | Default | Description |
| --- | --- | --- |
| `TARGET_SNI` | `youtube.com` | SNI applied to standard TLS configs (VLESS Reality SNI is preserved) |
| `ALLOW_INSECURE` | `true` | Sets `insecure`/`allowInsecure` so clients accept the spoofed SNI |
| `REQUIRE_TLS` | `false` | Set to `true` to keep only TLS-capable configs (drops plain Shadowsocks/TCP) |
| `MAX_TEST` | `1500` | Maximum candidates tested per run |
| `IPINFO_TOKEN` | *(secret)* | IPinfo Lite token for unlimited country lookups (`ip-api.com` fallback used if unset) |
