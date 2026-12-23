# OpenSnitch Phoenix LiveView Firewall UI (`Opensnitch`)

A local Elixir Phoenix LiveView replacement for `opensnitch-ui` that connects directly to the OpenSnitch daemon (`opensnitchd`) over gRPC. It provides real-time outbound connection monitoring, synchronous pop-up approval modals, instant local ASN IP ownership lookups, on-demand RDAP WHOIS records, dual SQLite/PostgreSQL rule persistence, and selectable authentication.

---

## Features

- **Real-Time Connection Stream:** Monitors outbound connections with process path, PID, arguments, destination host/IP, port, and protocol.
- **Interactive Pop-Up Prompts (`AskRule`):** Pauses unknown outbound packets until you click Allow or Deny (Once or Always) in the browser modal.
- **IP Ownership & RDAP Lookups:** Resolves ASN organization names locally in microseconds via MaxMind GeoLite2-ASN (`geolix`) with zero-downtime hot-reloading, plus one-click deep RDAP WHOIS lookups cached in `:ets`.
- **Flexible Views & Quick Rules:** Filter traffic by process, domain, IP, port, or ASN; toggle between a flat timeline and process-grouped views; or create rules directly from any table row or custom rule form.
- **Selectable Persistence (`DB_ADAPTER`):** Store and sync permanent firewall rules (`Notifications` bidirectional gRPC stream) using either **SQLite** or **PostgreSQL**.
- **Selectable Authentication (`AUTH_MODE`):** Protect `/snitch` via **HTTP Basic Auth**, **Phoenix Accounts (`mix phx.gen.auth`)**, or **Disabled (`none`)** at runtime.

---

## Prerequisites

- **Linux** with `opensnitchd` installed
- **Elixir** `~> 1.16` and **Erlang/OTP** `~> 26`
- **Protocol Buffers Compiler** (`protobuf-compiler` / `protoc`) — *only needed when building real `.pb.ex` files*
- **MaxMind Account ID & License Key** (free account from MaxMind to download `GeoLite2-ASN.mmdb`)

Install system dependencies on Debian/Ubuntu:

```bash
sudo apt update
sudo apt install -y protobuf-compiler git curl build-essential tar
```

---

## Installation & Protobuf Generation

### 1. Install Elixir Dependencies

```bash
mix deps.get
```

### 2. Generate Protobuf & gRPC Modules (`mix proto.*`)

Use the built-in Mix aliases to generate temporary stubs for immediate compilation or build the real `Protocol.UI.Service` stubs from OpenSnitch's `ui.proto`:

#### Option A: Quick Start with Temporary Stubs (No `protoc` required)
```bash
mix proto.stubs && mix compile
```

#### Option B: Build Real gRPC Definitions (`ui.proto` -> `ui.pb.ex`)
Place OpenSnitch's `ui.proto` into `priv/proto/ui.proto` (or `./ui.proto` in the project root) and run `mix proto.build`. It automatically removes temporary stubs, installs `protoc-gen-elixir` if missing, compiles `lib/opensnitch/snitch/proto/ui.pb.ex`, and recompiles the project:

```bash
# Download ui.proto into priv/proto/ui.proto
mkdir -p priv/proto
curl -fL "https://githubusercontent.com" -o priv/proto/ui.proto

# Remove stubs and generate real Elixir gRPC code
mix proto.build
```

Verify the generated service loads cleanly:

```bash
iex -S mix -e "IO.inspect(Protocol.UI.Service.__meta__(:name))"
# Expected output: "protocol.UI"
```

---

## GeoLite2 ASN Database Setup & Auto-Updates

### 1. Create Data Directory & Download Initial Database

Create `/var/lib/snitch-phoenix` and run `mix geolite2.update` using your free MaxMind Account ID and License Key:

```bash
sudo mkdir -p /var/lib/snitch-phoenix
sudo chown -R USER:USER /var/lib/snitch-phoenix

MAXMIND_ACCOUNT_ID="YOUR_ACCOUNT_ID" \
MAXMIND_LICENSE_KEY="YOUR_LICENSE_KEY" \
GEOLITE2_DIR="/var/lib/snitch-phoenix" \
mix geolite2.update
```
Ensure `config/config.exs` points `Geolix` to the database path:

```elixir
config :geolix,
  databases: [
    %{
      id: :asn,
      adapter: Geolix.Adapter.MMDB2,
      source: "/var/lib/snitch-phoenix/GeoLite2-ASN.mmdb"
    }
  ]
```

*(Note: `Opensnitch.Snitch.IpLookup` checks the `.mmdb` file's modification timestamp every 6 hours and automatically runs `Geolix.reload_databases/0` without requiring an app restart.)*

---

## Database & Seeds Setup (`DB_ADAPTER`)

Running `mix ecto.setup` creates the database, runs migrations, and executes `priv/repo/seeds.exs` to seed baseline rules (loopback `127.0.0.0/8`, RFC1918 LAN `10.0.0.0/8` & `192.168.0.0/16`, DNS port `53`, and NTP port `123`). If `mix phx.gen.auth` is installed, it also seeds an initial admin account.

### SQLite (Default)
```bash
DB_ADAPTER=sqlite SQLITE_PATH="/var/lib/snitch-phoenix/snitch.db" mix ecto.setup
```

### PostgreSQL
```bash
DB_ADAPTER=postgres DATABASE_URL="ecto://postgres:postgres@localhost/snitch_dev" mix ecto.setup
```

### Re-running Seeds Independently (with Optional Admin Credentials)
```bash
ADMIN_EMAIL="you@example.com" ADMIN_PASSWORD="YourStrongPassword123!" mix run priv/repo/seeds.exs
```

---

## Authentication Modes (`AUTH_MODE`)

Control how `/snitch` is protected using the `AUTH_MODE` environment variable:

| `AUTH_MODE` | Behavior | Required Environment Variables |
| :--- | :--- | :--- |
| `basic` *(default)* | HTTP Basic Auth prompt in browser | `SNITCH_USER` (defaults to `admin`), `SNITCH_PASSWORD` |
| `accounts` | Full Phoenix user login (`mix phx.gen.auth`) | None (requires running `mix phx.gen.auth Accounts User users` & `mix ecto.setup` first) |
| `none` | Open access (use only on trusted localhost) | None |

---

## Registration

Setting `ENABLE_REGISTRATION=true` enables user registration

---

## Configuring `opensnitchd`

Configure the OpenSnitch daemon to connect to your Phoenix gRPC server on `127.0.0.1:50051`. Edit `/etc/opensnitchd/default-config.json`:

```json
{
  "Server": {
    "Address": "127.0.0.1:50051",
    "Authentication": {
      "Type": "simple"
    }
  },
  "DefaultAction": "deny",
  "DefaultDuration": "once",
  "InterceptUnknown": true
}
```

Stop the default Python desktop UI (if installed) and restart the daemon:

```bash
sudo systemctl stop opensnitch-ui
sudo systemctl restart opensnitchd
```

---

## Running in Development

```bash
AUTH_MODE=basic \
SNITCH_USER=admin \
SNITCH_PASSWORD=secret \
DB_ADAPTER=sqlite \
SQLITE_PATH="priv/snitch.db" \
mix phx.server
```

Open your browser to **`http://localhost:4000/snitch`**.
Ensure `config/config.exs` points `Geolix` to the database path:

```elixir
config :geolix,
  databases: [
    %{
      id: :asn,
      adapter: Geolix.Adapter.MMDB2,
      source: "/var/lib/snitch-phoenix/GeoLite2-ASN.mmdb"
    }
  ]
```

*(Note: `Opensnitch.Snitch.IpLookup` checks the `.mmdb` file's modification timestamp every 6 hours and automatically runs `Geolix.reload_databases/0` without requiring an app restart.)*

---

## Database & Seeds Setup (`DB_ADAPTER`)

Running `mix ecto.setup` creates the database, runs migrations, and executes `priv/repo/seeds.exs` to seed baseline rules (loopback `127.0.0.0/8`, RFC1918 LAN `10.0.0.0/8` & `192.168.0.0/16`, DNS port `53`, and NTP port `123`). If `mix phx.gen.auth` is installed, it also seeds an initial admin account.

### SQLite (Default)
```bash
DB_ADAPTER=sqlite SQLITE_PATH="/var/lib/snitch-phoenix/snitch.db" mix ecto.setup
```

### PostgreSQL
```bash
DB_ADAPTER=postgres DATABASE_URL="ecto://postgres:postgres@localhost/snitch_dev" mix ecto.setup
```

### Re-running Seeds Independently (with Optional Admin Credentials)
```bash
ADMIN_EMAIL="you@example.com" ADMIN_PASSWORD="YourStrongPassword123!" mix run priv/repo/seeds.exs
```

---

## Authentication Modes (`AUTH_MODE`)

Control how `/snitch` is protected using the `AUTH_MODE` environment variable:

| `AUTH_MODE` | Behavior | Required Environment Variables |
| :--- | :--- | :--- |
| `basic` *(default)* | HTTP Basic Auth prompt in browser | `SNITCH_USER` (defaults to `admin`), `SNITCH_PASSWORD` |
| `accounts` | Full Phoenix user login (`mix phx.gen.auth`) | None (requires running `mix phx.gen.auth Accounts User users` & `mix ecto.setup` first) |
| `none` | Open access (use only on trusted localhost) | None |

---

## Configuring `opensnitchd`

Configure the OpenSnitch daemon to connect to your Phoenix gRPC server on `127.0.0.1:50051`. Edit `/etc/opensnitchd/default-config.json`:

```json
{
  "Server": {
    "Address": "127.0.0.1:50051",
    "Authentication": {
      "Type": "simple"
    }
  },
  "DefaultAction": "deny",
  "DefaultDuration": "once",
  "InterceptUnknown": true
}
```

Stop the default Python desktop UI (if installed) and restart the daemon:

```bash
sudo systemctl stop opensnitch-ui
sudo systemctl restart opensnitchd
```

---

## Running in Development

```bash
AUTH_MODE=basic \
SNITCH_USER=admin \
SNITCH_PASSWORD=secret \
DB_ADAPTER=sqlite \
SQLITE_PATH="priv/snitch.db" \
mix phx.server
```

Open your browser to **`http://localhost:4000/snitch`**.

---

## Production Deployment (`systemd` Services & Timer)

### 1. Create Protected Environment File (`/etc/snitch-phoenix.env`)

Generate a production secret key (`mix phx.gen.secret`) and save all runtime secrets to `/etc/snitch-phoenix.env`:

```ini
SECRET_KEY_BASE=PASTE_GENERATED_SECRET_HERE

# Authentication Mode: "basic", "accounts", or "none"
AUTH_MODE=basic
SNITCH_USER=admin
SNITCH_PASSWORD=CHANGE_ME_TO_STRONG_PASSWORD

# Database Adapter: "sqlite" or "postgres"
DB_ADAPTER=sqlite
SQLITE_PATH=/var/lib/snitch-phoenix/snitch.db
# DATABASE_URL=ecto://user:pass@localhost/snitch_prod

# MaxMind GeoLite2 Credentials (for weekly auto-updates)
MAXMIND_ACCOUNT_ID=YOUR_ACCOUNT_ID
MAXMIND_LICENSE_KEY=YOUR_LICENSE_KEY
GEOLITE2_DIR=/var/lib/snitch-phoenix
```

Lock down file permissions so only root and your service user can read the secrets:

```bash
sudo chmod 600 /etc/snitch-phoenix.env
sudo chown YOUR_LINUX_USER:YOUR_LINUX_USER /etc/snitch-phoenix.env
```

### 2. Create Main Application Unit (`/etc/systemd/system/snitch-phoenix.service`)

```ini
[Unit]
Description=OpenSnitch Elixir Phoenix LiveView Firewall UI
After=network.target
Before=opensnitchd.service

[Service]
Type=simple
User=YOUR_LINUX_USER
Group=YOUR_LINUX_USER
WorkingDirectory=/opt/opensnitch

Environment="MIX_ENV=prod"
Environment="PHX_SERVER=true"
Environment="PORT=4000"
EnvironmentFile=/etc/snitch-phoenix.env

ExecStartPre=/usr/bin/mix ecto.migrate
ExecStart=/usr/bin/mix phx.server
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

### 3. Create Weekly GeoLite2 Update Units

Create `/etc/systemd/system/geolite2-update.service`:

```ini
[Unit]
Description=Update MaxMind GeoLite2-ASN Database
After=network-online.target

[Service]
Type=oneshot
User=YOUR_LINUX_USER
Group=YOUR_LINUX_USER
WorkingDirectory=/opt/opensnitch
EnvironmentFile=/etc/snitch-phoenix.env
ExecStart=/usr/bin/mix geolite2.update
```

Create `/etc/systemd/system/geolite2-update.timer`:

```ini
[Unit]
Description=Weekly GeoLite2-ASN Database Update

[Timer]
OnCalendar=Wed *-*-* 04:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

### 4. Enable & Start Everything

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now snitch-phoenix.service
sudo systemctl enable --now geolite2-update.timer

# Verify status
sudo systemctl status snitch-phoenix.service
sudo systemctl list-timers geolite2-update.timer
```

---

## Project Architecture

| File Path | Responsibility |
| :--- | :--- |
| `scripts/gen_snitch_stubs.exs` | Generates temporary `Protocol.*` & `Protocol.UI.Service` stubs (`mix proto.stubs`) |
| `scripts/build_real_protos.exs` | Removes temporary stubs and compiles `priv/proto/ui.proto` (`mix proto.build`) |
| `scripts/update_geolite2.exs` | Downloads and atomically swaps `GeoLite2-ASN.mmdb` (`mix geolite2.update`) |
| `priv/proto/ui.proto` | Upstream OpenSnitch gRPC & Protobuf contract |
| `priv/repo/seeds.exs` | Idempotent baseline firewall rules & optional admin user creation |
| `lib/opensnitch/snitch/proto/ui.pb.ex` | Auto-generated Elixir structs and `Protocol.UI.Service` |
| `lib/opensnitch/snitch/server.ex` | gRPC server handling `Subscribe`, `Ping`, `AskRule`, and `Notifications` |
| `lib/opensnitch/snitch/rule_manager.ex` | Ecto persistence + real-time rule synchronization over gRPC |
| `lib/opensnitch/snitch/ip_lookup.ex` | Local MaxMind ASN lookups (`Geolix` with hot-reload) + `:ets`-cached RDAP WHOIS |
| `lib/opensnitch_web/snitch_auth_hook.ex` | LiveView `on_mount` hook enforcing `AUTH_MODE` on WebSocket mounts |
| `lib/opensnitch_web/live/connections_live.ex` | Phoenix LiveView dashboard, pop-up modal, filters, and rule controls |
