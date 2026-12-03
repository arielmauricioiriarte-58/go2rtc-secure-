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

## Security Best Practices for Deployment

go2rtc exposes a HTTP API and media ports that can allow unauthorized access to your cameras and network if misconfigured. Follow these recommendations:

1. **Bind the API to localhost only** in production, unless you need external access:
   ```yaml
   api:
     listen: "127.0.0.1:1984"
   ```

2. **Enable authentication** if the API is reachable from other devices:
   ```yaml
   api:
     username: admin
     password: changeme
     local_auth: true
   ```

3. **Restrict allowed API paths** to reduce attack surface:
   ```yaml
   api:
     allow_paths:
       - /api
       - /api/streams
       - /api/webrtc
       - /api/frame.jpeg
   ```

4. **Disable dangerous modules** you do not use (especially `exec`):
   ```yaml
   app:
     modules: [api, rtsp, webrtc, mjpeg]
   ```

5. **Never expose ports 1984, 8554, or 8555 directly to the Internet.** Use a reverse proxy (Nginx, Caddy, Traefik) with TLS and authentication.

6. **Keep go2rtc updated.** Security fixes are released in new versions.

## Known Security Considerations

- The HTTP API (`/api/config`) can modify the configuration file. If unauthenticated and reachable from the network, an attacker can inject `exec:` streams and achieve remote code execution.
- Camera credentials in `go2rtc.yaml` are stored in plaintext. Protect the config file with filesystem permissions (`0600`) and restrict API access.
- By default, go2rtc listens on all interfaces (`:1984`). Change this to `127.0.0.1:1984` unless you need LAN access.
