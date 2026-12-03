# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| >= 1.10.0 | :white_check_mark: |
| < 1.10.0  | :x:                |

## Reporting a Vulnerability

Please report security vulnerabilities by opening a private issue or emailing the maintainer.

**Do not** post sensitive information (camera credentials, API passwords, tokens) in public issues.

Include the following in your report:
- go2rtc version
- Operating system and architecture
- Steps to reproduce
- Impact assessment

---

## Security Improvements in this Fork (`arielmauricioiriarte-58/go2rtc-secure-`)

This fork applies security hardening on top of the original [AlexxIT/go2rtc](https://github.com/AlexxIT/go2rtc) project. Below is a detailed list of every change made, the vulnerability it addresses, and how it protects you.

### 1. API bound to localhost by default

**File:** `internal/api/api.go`

**Change:** The default HTTP API listen address changed from `:1984` (all interfaces) to `127.0.0.1:1984` (localhost only).

**Why:** By default, go2rtc exposed its API on every network interface. Anyone on your LAN could reach `http://<your-ip>:1984/api/config`, read your camera credentials, and inject malicious streams. Binding to localhost prevents remote access unless you explicitly opt in.

**Vulnerabilities mitigated:** Unauthenticated API exposure on the local network.

---

### 2. Secrets masked in `GET /api/config`

**File:** `internal/api/config.go`

**Change:** The `GET /api/config` endpoint now runs the configuration file content through `creds.SecretString()` before sending it to the client. This masks camera credentials (RTSP usernames/passwords), API passwords, and other secret values with `***`.

**Why:** Previously, `GET /api/config` returned the raw YAML file in plaintext, including all RTSP camera credentials and API passwords. This bypassed the credential masking already present on `/api/streams`. An unauthenticated attacker on the same network could recover all secrets by calling `/api/config` instead of `/api/streams`.

**Vulnerabilities mitigated:** Issue #2298 — Credential leakage in plaintext via `/api/config`.

---

### 3. Block `exec:` stream sources via API

**File:** `internal/api/config.go`

**Change:** POST and PATCH requests to `/api/config` are now rejected if they contain an `exec:` stream definition. The check runs both on the raw input and on the merged configuration (for PATCH operations).

**Why:** The `exec:` protocol allows go2rtc to run arbitrary system commands (e.g., `ffmpeg`, shell scripts). An attacker who can write to `/api/config` can inject a stream like `exec:sh -c "rm -rf /"` or `exec:touch /tmp/pwned`, achieving remote code execution as the go2rtc process user when the stream is loaded.

**Vulnerabilities mitigated:** Issue #1878, ZDI-26-561 — Remote Code Execution via `exec:` stream injection.

**Scope note — what was already protected:** go2rtc already rejects `exec:` for streams created
at runtime. The `exec` module calls `streams.MarkInsecure("exec")`, and `streams.Validate()`
refuses insecure schemes for every source that arrives through `PUT`/`PATCH`/`POST /api/streams`,
`/api/webrtc`, `/api/frame.jpeg`, `/api/stream.*` and `streams.GetOrPatch()`. The gap this patch
closes is `/api/config`: it writes the YAML file directly, and a source stored there is loaded at
startup by `NewStream()`, which never calls `Validate()`.

**Known limitation:** the check is a case-insensitive substring match on the raw and merged YAML.
It will also reject a config that merely *mentions* `exec:` in a comment or an unrelated value,
so if you hit a false positive, remove the `exec` module instead of relying on this filter.

---

### 4. Restrictive file permissions on config writes

**File:** `internal/api/config.go`

**Change:** Config writes now use `0600` (owner read/write only) instead of `0644`
(world-readable), and both write paths `chmod` the file afterwards.

**Files:** `internal/api/config.go` (`POST`/`PATCH /api/config`) and `internal/app/config.go`
(`PatchConfig`, used by `PUT`/`DELETE /api/streams`).

**Why:** The config file `go2rtc.yaml` stores camera credentials, API passwords, and tokens in
plaintext. Writing it with `0644` allowed any other user on the system to read it.

**Why the `chmod` matters:** `os.WriteFile` applies its permission argument only when it
*creates* the file. On an existing `go2rtc.yaml` the mode is left untouched, so changing `0644`
to `0600` alone would not have fixed an already world-readable file. Calling `os.Chmod` after
the write enforces `0600` every time.

**Also fixed:** `internal/app/config.go` still wrote with `0644`. Since `PUT /api/streams` and
`DELETE /api/streams` go through `PatchConfig`, that path would have silently restored the
permissive mode after the `/api/config` fix.

**Vulnerabilities mitigated:** Local privilege escalation / credential theft by other local users.

---

### 5. Stronger loopback detection for authentication bypass

**File:** `internal/api/api.go`

**Change:** `isLoopback()` now uses `net.ParseIP().IsLoopback()` instead of a naive string prefix check (`strings.HasPrefix(remoteAddr, "127.")`).

**Why:** The old check only matched strings starting with `127.` and `[::1]`. It could miss IPv6 loopback variants or be fooled by crafted addresses. Using Go's standard `net.IsLoopback()` is the correct, robust way to detect loopback connections.

**Vulnerabilities mitigated:** Authentication bypass on non-standard loopback addresses.

---

### 6. CORS no longer uses wildcard `*` by default

**File:** `internal/api/api.go`

**Change:** CORS (`Access-Control-Allow-Origin`) now requires an explicit `origin` value in the config. If `origin: "*"` is set, a warning is logged. If no origin is configured, CORS headers are not added at all.

**Why:** A wildcard CORS policy (`*`) allowed any website to make cross-origin requests to the go2rtc API. Combined with CSRF (see below), this enabled drive-by attacks where a victim visiting a malicious site could have their browser send authenticated requests to go2rtc running on localhost.

**Vulnerabilities mitigated:** CVE-2024-29192 — Cross-Site Request Forgery (CSRF).

---

### 7. XSS fixed in `www/index.html`

**File:** `www/index.html`

**Change:** Stream names are now sanitized with an `escapeHtml()` function before being inserted into the DOM via `innerHTML`.

**Why:** The `index.html` page fetched stream names from `/api/streams` and inserted them directly into HTML using `innerHTML`. A stream named `<img src=x onerror=alert(1)>` would execute JavaScript in the browser of anyone viewing the page.

**Vulnerabilities mitigated:** CVE-2024-29191 — DOM-based Cross-Site Scripting (XSS).

---

### 8. XSS fixed in `www/links.html`

**File:** `www/links.html`

**Change:** The `src` URL parameter is now sanitized (HTML-breaking characters removed) and all interpolations use `encodeURIComponent()` instead of raw string interpolation.

**Why:** The `links.html` page appended the `src` GET parameter directly into HTML via `innerHTML` and into link `href` attributes. A malicious `src` value like `foo"><img src=x onerror=alert(1)>` would execute JavaScript.

**Vulnerabilities mitigated:** CVE-2024-29191, GHSL-2023-205 — DOM-based Cross-Site Scripting (XSS).

---

## Recommended Secure Deployment

For production use, create a `go2rtc.yaml` based on `go2rtc.yaml.example` with at minimum:

```yaml
api:
  listen: "127.0.0.1:1984"
  username: admin
  password: <strong-password>
  # Keep this false if you use the Home Assistant integration, which sends no
  # credentials. Loopback is already unreachable from the network.
  local_auth: true
  allow_paths:
    - /api
    - /api/streams
    - /api/webrtc
    - /api/ws
    - /api/schemes
    - /api/preload
    - /api/frame.jpeg

app:
  modules:
    - api
    - rtsp
    - webrtc
    - mjpeg
```

> **Note:** `local_auth: true` works with the official Home Assistant integration as long as you
> also set `username` and `password` under `go2rtc:` in Home Assistant. A restrictive
> `allow_paths` additionally requires `/api/ws`, `/api/schemes` and `/api/preload`. See the
> ecosystem section below before copying this block into a Home Assistant deployment.

### Key rules

1. **Never expose ports 1984, 8554, or 8555 directly to the Internet.** Use a reverse proxy (Nginx, Caddy, Traefik) with TLS and authentication.
2. **Disable the `exec` module** unless you strictly need it. It allows arbitrary command execution.
3. **Protect `go2rtc.yaml`** with filesystem permissions: `chmod 600 go2rtc.yaml`. It contains credentials in plaintext.
4. **Use strong, unique passwords** for the API and for any camera credentials stored in the config.
5. **Keep go2rtc updated.** Security fixes are released in new versions.

## Verification

The code in this repository was built and tested with Go 1.27.4 (windows/amd64):

```bash
go build ./...                                    # OK
go test ./internal/api/... ./internal/streams/... # OK
```

A runtime smoke test against a local instance confirmed the security behaviour:

| Check | Expected | Result |
| --- | --- | --- |
| `GET /api/config` with `rtsp://admin:SuperSecret123@192.168.1.10/stream` in the config | credentials masked | `rtsp://***@192.168.1.10/stream` |
| `POST /api/config` with an `exec:` stream | rejected | `403 Forbidden` |
| `PUT /api/streams?src=exec:id` | rejected | `400 Bad Request` |

`go vet ./...` reports only pre-existing style warnings in upstream packages
(`pkg/bits`, `pkg/mqtt`, `pkg/webrtc`), none in the files changed by this fork.

## Ecosystem Compatibility Notes

Hardening the defaults can break integrations that talk to the go2rtc HTTP API. This section
documents the known interactions so you can plan a migration instead of discovering breakage
in production.

### Home Assistant: `home-assistant-libs/python-go2rtc-client` + `home-assistant/core`

The Home Assistant `go2rtc` integration is the most important consumer of this API. Two pieces
matter: the client library and the integration code that builds its HTTP session. Verified
against `main` of both repositories.

**Endpoints used:** `GET /api`, `GET|PUT /api/streams`, `GET /api/schemes`,
`GET|PUT|DELETE /api/preload`, `POST /api/webrtc`, `GET /api/frame.jpeg`, and the WebSocket
`/api/ws`. `/api/config` is never called.

| Change in this fork | Impact |
| --- | --- |
| Secrets masked on `GET /api/config` | **None** — endpoint not used |
| `exec:` rejected on API writes | **None** — the integration only adds real sources (`rtsp:`, `ffmpeg:`, ...) |
| `0600` on config writes | **No functional impact**, but relevant: the integration rewrites `streams` in the config whenever a camera changes, and that path previously reset the mode to `0644` |
| Default bind `127.0.0.1:1984` | **No effect on the HA-managed instance** (it uses a Unix socket). For a self-hosted instance, HA must reach that host or network namespace |
| `api.username` / `api.password` | **Supported** — see below |
| `api.local_auth: true` | **Supported** — see below |
| `api.allow_paths` restriction | **Breaks the integration** unless `/api/ws`, `/api/schemes` and `/api/preload` are allowed |

**Authentication works, but not inside the client library.** The library itself sends no
credentials; `home-assistant/core` injects them at the `aiohttp.ClientSession` level:

```python
session = async_create_clientsession(
    hass, headers={"Authorization": encode_basic_auth(username, password)}
)
```

The same session is used for HTTP and for the WebSocket upgrade, so both are authenticated. To
use a self-hosted, authenticated go2rtc, configure the URL and the credentials in Home
Assistant:

```yaml
go2rtc:
  url: http://127.0.0.1:1984
  username: admin
  password: <strong-password>
```

With that in place, `api.username` / `api.password` and `api.local_auth: true` both work. Without
`username`/`password`, Home Assistant falls back to its shared session with no credentials, and
every request returns `401`.

**The HA-managed instance is already hardened.** When Home Assistant starts go2rtc itself (the
default on Home Assistant OS and Home Assistant Container), it:

- connects over a **Unix socket** (`UnixConnector`), not TCP, so nothing is exposed on the network;
- generates **random credentials** with `token_hex()` when none are configured;
- writes a config with `local_auth: true`, a restricted `allow_paths` list,
  `exec.allow_paths: [ffmpeg]`, `rtsp: 127.0.0.1:18554` and an empty `ice_servers` list;
- only opens TCP port `11984` when `debug_ui: true`, which the official documentation warns
  should be temporary.

Because the managed instance uses a Unix socket, changing the default `listen` in this fork has
no effect on it. The default only matters when you run go2rtc yourself.

**`allow_paths`:** if you restrict paths, include `/api`, `/api/streams`, `/api/schemes`,
`/api/preload`, `/api/webrtc`, `/api/frame.jpeg` and `/api/ws`. Omitting `/api/ws` in particular
breaks live view while leaving the rest of the integration looking healthy, which is a confusing
failure mode. `go2rtc.yaml.example` in this repository lists all of them.

### Home Assistant add-on: `AlexxIT/hassio-addons` (the `go2rtc` app)

The add-on is a **separate distribution channel**, and it does **not** contain this fork's
patches. `go2rtc/config.yaml` declares `image: alexxit/go2rtc`, the add-on directory contains no
Dockerfile, and Home Assistant therefore pulls AlexxIT's prebuilt image (currently `1.10.0`).
Installing the add-on gives you upstream go2rtc with upstream defaults. To run this fork under
Home Assistant you have to build your own image or run the fork standalone (see the end of this
section).

**What the add-on grants the process.** From `AlexxIT/hassio-addons/go2rtc/config.yaml`:

| Setting | Effect |
| --- | --- |
| `host_network: true` | go2rtc binds the host's interfaces directly, not an isolated container network |
| `ingress: true`, `ingress_port: 1984` | the sidebar panel is a reverse proxy to port 1984 |
| `map: ["config:rw", "media", "ssl"]` | read-write access to Home Assistant's `/config`; read access to `/media` and `/ssl` |
| `homeassistant_api: true` | a Supervisor token with access to the Home Assistant API |
| `image: alexxit/go2rtc` | upstream binary, none of the patches in this fork |

The container runs as **root** (`docker/Dockerfile` has no `USER`) and starts
`go2rtc -config /config/go2rtc.yaml`, so `/config/go2rtc.yaml` is a file inside Home Assistant's
own configuration directory.

**The default exposure.** Upstream's API default is `listen: ":1984"` — every interface, no
authentication. On the add-on that means the go2rtc API is reachable from the LAN at
`http://<home-assistant>:1984` out of the box. Combined with `POST /api/config` and
`POST /api/restart`, that is a remote code execution path:

1. `POST /api/config` with `streams: {x: exec:<command>}` writes the file. Nothing validates
   `exec:` on that path and the file is written `0644`.
2. `POST /api/restart` re-executes the process (`syscall.Exec`), which loads the new config.
3. Requesting that stream runs the command as root, with `/config` writable and the Supervisor
   token in the environment.

This is the ZDI-26-561 class of issue, reachable without authentication. This fork closes step 1
by rejecting any `POST`/`PATCH /api/config` payload that contains `exec:` (`403`), masks
credentials on `GET /api/config`, and writes the file `0600`.

**Ingress and the loopback default (important).** Home Assistant Core runs with
`network_mode: host`, so the integration can reach `http://127.0.0.1:1984`. Supervisor ingress
cannot: for `host_network` add-ons it proxies to the hassio bridge gateway,
`http://172.30.32.1:<ingress_port>` (`supervisor/apps/app.py` uses `app.ip_address`, which for a
host-network app is `network.gateway`, and the hassio network is `172.30.32.0/23`). A process
bound to `127.0.0.1` does **not** accept connections addressed to `172.30.32.1`.

Consequences of this fork's `127.0.0.1:1984` default on the add-on:

- the HA integration keeps working if it is configured with `go2rtc: url: http://127.0.0.1:1984`;
- the **sidebar panel breaks** (`502`), because ingress arrives on `172.30.32.1`;
- the API is no longer reachable from the LAN, which is the point.

If you want both the sidebar panel and the loopback-style isolation, bind the hassio gateway
instead:

```yaml
api:
  listen: "172.30.32.1:1984"
```

That address is reachable by ingress and by Home Assistant Core, and normally not by the LAN.
Confirm it first with `ip -4 addr show hassio` on the host; `172.30.32.1` is the default on
standard Home Assistant OS and Supervised installations.

If you must keep `:1984` on every interface, at least add authentication and restrict paths:

```yaml
api:
  listen: ":1984"
  username: admin
  password: <strong-password>
  local_auth: true
  allow_paths:
    - /
    - /api
    - /api/streams
    - /api/ws
    - /api/webrtc
    - /api/frame.jpeg
    - /api/preload
    - /api/schemes
```

and configure the same credentials for the integration:

```yaml
go2rtc:
  url: http://127.0.0.1:1984
  username: admin
  password: <strong-password>
```

Ingress does not inject credentials, so enabling authentication can make the sidebar panel ask
for them or fail. Test it before relying on it.

**To run this fork instead of the add-on.** The add-on cannot be pointed at a different image.
Two workable options:

1. **Standalone container.** Build `docker/Dockerfile` from this repository, run it with
   `--network host` and a config that binds `127.0.0.1:1984`, then set
   `go2rtc: url: http://127.0.0.1:1984` in `configuration.yaml`. Home Assistant Core is on the
   host network, so it can reach loopback; the LAN cannot. You lose the sidebar panel, which is
   expected for a hardened deployment.
2. **Local add-on.** Fork `AlexxIT/hassio-addons`, replace `image:` with `build: true`, add a
   `Dockerfile` that builds this repository, and install it as a local add-on. The add-on still
   needs `host_network` for RTSP and WebRTC, so read the ingress note above.

**Exposure that this fork does not change.** The RTSP server still defaults to `:8554` and the
WebRTC server to `:8555` on every interface, because LAN clients need them. RTSP supports
`username`/`password`, but they are unset by default, so anyone on the LAN who knows a stream
name can watch it. Restrict those ports at the firewall if that matters to you.

**Blast radius beyond go2rtc.** `map: config:rw` plus `homeassistant_api: true` means that any
code execution inside go2rtc also yields Home Assistant's configuration directory and API. Run
the add-on only on a trusted network, or prefer the standalone deployment above.

### Prometheus: `LukeHandle/go2rtc-exporter`

Verified against the exporter's `main` branch (3 commits at the time of writing). It is a small,
recently created project — review it yourself before depending on it.

**What it does:** on each Prometheus scrape it queries `GET /api` and `GET /api/streams` and
converts the response into metrics. It never writes to the API.

| Change in this fork | Impact on the exporter |
| --- | --- |
| Secrets masked on `GET /api/config` | **None** — the exporter does not call this endpoint |
| `exec:` rejected on API writes | **None** — read-only client |
| Default bind changed to `127.0.0.1:1984` | **Compatible by default** — the exporter's own default `GO2RTC_URL` is `http://127.0.0.1:1984`. **Breaks** if the exporter runs in a different container or host. |
| API authentication enabled | **Breaks** — the exporter has no authentication support |

**Why authentication breaks it:** `internal/go2rtc/client.go` builds requests without an
`Authorization` header, and there is no credential flag or environment variable. If you set
`api.username` / `api.password`, or `api.local_auth: true`, the exporter receives `401` and
reports `go2rtc_up 0`.

**Workarounds (pick one):**

1. Keep the API bound to loopback without credentials and run the exporter on the same host.
   This is the simplest option and keeps the API unreachable from the network.
2. Put a reverse proxy in front of go2rtc that injects Basic authentication, and point the
   exporter at the proxy.
3. Run go2rtc and the exporter in the same container or network namespace.

**The exporter's own exposure:** its default `LISTEN_ADDRESS` is `:9840`, which binds every
interface, and `/metrics` has no authentication. Set `LISTEN_ADDRESS=127.0.0.1:9840` or block
port `9840` at the firewall. Note that stream names are emitted as Prometheus labels, so
descriptive camera names become readable metadata for anyone who can reach `/metrics`.

Its NixOS module is hardened (`DynamicUser`, `ProtectSystem = "strict"`, `ProtectHome`,
`NoNewPrivileges`), so the systemd service itself is in good shape.

### Other clients

- **Anything calling `POST` or `PATCH /api/config`** to add or edit streams will be rejected if
  the payload contains an `exec:` source. Edit `go2rtc.yaml` on disk instead, or remove the
  `exec:` entry from the payload.
- **Web UI, WebRTC and stream consumers** (`/api/streams`, `/api/webrtc`) are unaffected by the
  secret masking. They can still be affected by the localhost bind if they run on another host.
- **`api.local_auth: true`** requires credentials even for connections from loopback. Any local
  script, exporter or sidecar that relied on unauthenticated loopback access will need
  credentials or a proxy.

## Known Security Considerations (upstream, not yet fixed)

- **Issue #2298 (open):** `GET /api/config` exposes credentials in plaintext. **Fixed in this fork.**
- **Issue #2276 (open):** Release v1.9.14 bundles vulnerable Go dependencies already fixed in `master`. Consider building from `master` if you need the latest dependency patches.

---

## References

- [AlexxIT/go2rtc (original project)](https://github.com/AlexxIT/go2rtc)
- [CVE-2024-29191](https://nvd.nist.gov/vuln/detail/CVE-2024-29191) — XSS in links.html
- [CVE-2024-29192](https://nvd.nist.gov/vuln/detail/CVE-2024-29192) — CSRF in /api/config
- [CVE-2024-29193](https://nvd.nist.gov/vuln/detail/CVE-2024-29193) — XSS in index.html
- [ZDI-26-561](https://www.zerodayinitiative.com/advisories/ZDI-26-561) — Command Injection via exec: streams
- [GHSL-2023-205/207](https://securitylab.github.com/advisories/GHSL-2023-205_GHSL-2023-207_go2rtc) — GitHub Security Lab advisories
