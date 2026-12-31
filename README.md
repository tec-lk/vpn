# Free V2Ray Config Tester

Automatically fetches public V2Ray configs listed in `sources.txt`, rewrites TLS SNI to `youtube.com`, tests real HTTP connectivity through `sing-box`, labels working nodes by IP country code (`SG`, `US`, etc.), and publishes subscription files sorted by latency.

## Subscription Links
:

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
| `MAX_TEST` | `1500` | Maximum candidates collected and tested per run (`0` = no cap) |
| `TEST_URL` | `http://cp.cloudflare.com/generate_204` | Connectivity check URL run through each proxy |
| `IPINFO_TOKEN` | *(secret)* | IPinfo Lite token for concurrent country lookups (`ip-api.com/batch` used as fallback) |
