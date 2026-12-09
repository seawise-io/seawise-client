<p align="center">
  <a href="https://seawise.io">
    <img src="https://assets.seawise.io/email/seawise-logo-black.png" alt="Seawise.io" width="300">
  </a>
</p>
<p align="center">
  <a href="https://github.com/seawise-io/seawise-client/releases/latest"><img src="https://img.shields.io/github/v/release/seawise-io/seawise-client" alt="Latest Release"></a>
  <a href="https://github.com/seawise-io/seawise-client/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/seawise-io/seawise-client/ci.yml?label=build" alt="Build Status"></a>
  <a href="https://github.com/seawise-io/seawise-client/blob/main/LICENSE"><img src="https://img.shields.io/github/license/seawise-io/seawise-client" alt="License"></a>
  <a href="https://ghcr.io/seawise-io/seawise-client"><img src="https://img.shields.io/badge/ghcr.io-seawise--client-blue" alt="Container Registry"></a>
</p>

# Seawise.io Agent

Share your self-hosted apps with family, friends or clients. Jellyfin, Plex, Seerr, Immich, Home Assistant or anything else with a web page.

Run one Docker container, connect it to your [Seawise.io](https://seawise.io) account, and pick which apps to make reachable. Visitors sign in with Google, GitHub or an email link and only see the apps you share with them. Nothing for them to install.

Works behind CGNAT, double NAT and firewalls. No port forwarding, no VPN, no domain or DNS setup.

<p align="center">
  <img src=".github/assets/servers.png" alt="Your apps in the Seawise.io web app" width="800">
</p>

This is the Seawise.io Agent, version 2.x, the current release. The `:latest` and `:2` images run it. Upgrading from 1.x keeps your pairing, apps and password.

## Quick Start

```bash
docker run -d --name seawise \
  --restart unless-stopped \
  -p 127.0.0.1:8082:8082 \
  -v seawise-data:/config \
  --log-opt max-size=10m --log-opt max-file=3 \
  ghcr.io/seawise-io/seawise-client:latest
```

The `--log-opt` flags cap Docker's copy of the Agent's logs at 30 MB. To stay on 2.x when a later major version ships, use `:2` instead of `:latest`.

Open [http://localhost:8082](http://localhost:8082). To reach the web UI from other devices, publish the port on a LAN address instead of `127.0.0.1`. Hardened variants (read-only root, no capabilities) and NAS templates are in [`packaging/`](packaging/README.md).

1.x commands and templates keep working: `serve`, `--port`/`-p` and the 1.x environment variables are accepted. `--network host` still works; the Agent ignores `SEAWISE_HOST_NETWORK`.

## Setup

The web UI walks you through four steps:

1. **Set a password**, 10 to 72 bytes. This has to happen within 5 minutes of the Agent starting. If the window passes, run `docker restart seawise` and open the page again. A password set under 1.x keeps working, whatever its length.
2. **Name this Agent**, so you can recognise it in your Seawise.io account.
3. **Connect to your account.** The Agent shows a code. Click **Open Seawise.io to approve**, sign in, type the code and approve. **Skip, connect later** leaves it for later; **Connect to account** at the top of the page starts it again.
4. **Add your first app** by name, address and port, or **Skip for now**.

Each app gets its own address on `seawise.dev`. Apps are private: only you can open them after signing in, until you add them to a portal and invite people. **Settings** has **Change password**, and **Sign out** is in the sidebar. **Pause all** on the Apps page takes every app offline and keeps your links; **Resume all** brings back the apps that were enabled. **Disconnect** removes this Agent from your account and keeps your apps on this computer; if you connect again, each app gets a new link.

## What People Use It For

| App | Guide |
|-----|-------|
| Jellyfin | [Share Jellyfin with family](https://seawise.io/guides/share-jellyfin-with-family) |
| Seerr (Jellyseerr, Overseerr) | [Let friends request movies](https://seawise.io/guides/seerr-requests-from-anywhere) |
| Sonarr, Radarr, Prowlarr | [Your *arr stack from anywhere](https://seawise.io/guides/share-arr-stack) |
| Plex | [Plex in the browser](https://seawise.io/guides/share-plex-in-browser) |
| Immich | [Share Immich with family](https://seawise.io/guides/share-immich-with-family) |
| Home Assistant | [Home Assistant from anywhere](https://seawise.io/guides/home-assistant-remote-access) |
| Open WebUI, ComfyUI | [Share your local AI](https://seawise.io/guides/open-webui-share-with-friends) |

More in the [guides](https://seawise.io/guides), including CGNAT, sharing with clients and per-person access.

## Adding Apps

| Your app runs... | Host to use |
|------------------|-------------|
| In the same Docker Compose file or network | The service name, e.g. `grafana` |
| On the same machine | `host.docker.internal` (add `--add-host=host.docker.internal:host-gateway` on Linux) |
| On the same machine, Agent started with `--network host` | `localhost` |
| On another device on your network | Its IP, e.g. `192.168.1.50` |

Cloud metadata, link-local, multicast and reserved addresses can't be reached. An app that points at a public address, a mail port, a management API or your network gateway shows a note under its name, for information.

An app deleted on the Seawise.io website stays here turned off, with the note "Removed from your Seawise.io account. Turn it on to add it back." Turning it on publishes it again.

## FAQ

**Do I need port forwarding, a public IP or a domain?**
No. The Agent connects out to Seawise.io, so nothing on your router changes. It works behind CGNAT.

**Is it safe to share Jellyfin or Immich this way?**
Apps are private by default. Visitors sign in before they reach anything, and you choose who can open each app. Nothing on your network is opened to the internet.

**Do the people I share with need an account or an app?**
They sign in with Google, GitHub or an email link in any browser. Nothing to install.

**How is this different from Cloudflare Tunnel, Tailscale or ngrok?**
See [the comparison](https://seawise.io/compare). In short: no domain needed, sign-in for guests is built in, and you get portals, one page per group of people with the apps you share.

**What does it cost?**
The free plan covers one server, 30 apps and one portal. See [pricing](https://seawise.io/pricing).

## Docker Compose

```yaml
services:
  seawise:
    image: ghcr.io/seawise-io/seawise-client:latest
    container_name: seawise
    restart: unless-stopped
    ports:
      - "127.0.0.1:8082:8082"
    volumes:
      - seawise-data:/config
    logging:
      options:
        max-size: 10m
        max-file: "3"

volumes:
  seawise-data:
```

## Security

- **Outbound only.** The Agent opens the connection to Seawise.io. Nothing on your network is opened to the internet.
- **This Agent decides what is reachable.** Apps are added and changed only here. The Seawise.io website and servers can't add apps or change where they point.
- **Verified connection and signed instructions.** The Agent connects only to Seawise.io names, checks TLS, and acts only on instructions signed by Seawise.io.
- **Device key.** Pairing makes a key that never leaves this machine; every call to Seawise.io is signed with it.
- **Protected web UI.** Password required, stored as a bcrypt hash, with a growing delay after failed attempts. The first-run password window closes after 5 minutes.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SEAWISE_PORT` | `8082` | Web UI port. `--port`/`-p` overrides it. |
| `SEAWISE_BIND_ADDR` | `0.0.0.0` in a container, else `127.0.0.1` | Web UI listening address |
| `SEAWISE_DATA_DIR` | `/config` | Persistent data directory |
| `SEAWISE_TLS` | _(unset)_ | `auto` serves the web UI over HTTPS only, with a self-signed certificate. |
| `SEAWISE_TRUST_PROXY` | `false` | `true` behind a reverse proxy: login limits count the address in the last `X-Forwarded-For` entry and `X-Forwarded-Proto: https` is honoured, but only on connections from a loopback or private (RFC 1918, `fc00::/7`) address. Connections from any other address are treated as direct and their forwarded headers are ignored. A proxy on a public address is not supported. |
| `SEAWISE_ALLOWED_HOSTS` | _(unset)_ | Comma-separated DNS names allowed to reach the web UI, e.g. `agent.mycompany.com` behind an ingress. Not needed for localhost, LAN IPs or `*.local`. |
| `SEAWISE_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `PUID` / `PGID` | `1000` | User and group ID to run as when the container starts as root |
| `SEAWISE_HOST_NETWORK` | _(unset)_ | Read by 1.x only; the Agent ignores it. |

More settings are listed in [`cmd/seawise-agent/README.md`](cmd/seawise-agent/README.md#settings).

## Health Checks

| Endpoint | Returns | Use for |
|----------|---------|---------|
| `GET /healthz` | 200 while the web server responds | Liveness. The image's built-in Docker `HEALTHCHECK` uses it. |
| `GET /readyz` | 200 when paired and connected to Seawise.io, otherwise 503 | Readiness. The body includes `paired`, `tunnel_up` and `version`. |

Both are unauthenticated. With `SEAWISE_TLS=auto`, plain HTTP answers them to the same machine only.

## Updating

```bash
docker pull ghcr.io/seawise-io/seawise-client:latest
docker stop seawise && docker rm seawise
# Run the same docker run command again. Pairing, apps and password are kept in the volume.
```

With Compose: `docker compose pull && docker compose up -d`. The Agent never updates itself; the web UI says when a signed new version is available.

## Platform Support

- **Images:** Linux amd64, arm64 and armv7 (Raspberry Pi, most NAS devices)
- **Hosts:** Linux, macOS and Windows with Docker, Unraid, Synology, TrueNAS
- **Requirements:** Docker 20+, outbound HTTPS (port 443)

## Documentation

- [Quick start](https://docs.seawise.io/getting-started/quick-start)
- [Apps](https://docs.seawise.io/apps)
- [Portals and sharing](https://docs.seawise.io/portals)
- [Agent configuration](https://docs.seawise.io/client/configuration)
- [Security](https://docs.seawise.io/security)
- [Guides](https://seawise.io/guides)

## License

MIT.
