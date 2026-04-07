# mtls — Mythic C2 Profile

A mutual TLS (mTLS) C2 profile for the [Mythic](https://github.com/its-a-feature/Mythic) C2 framework using **raw TLS sockets** — no HTTP layer.

---

## Overview

This profile provides a raw TLS tunnel with mutual certificate authentication. The agent opens a persistent TLS connection to the server and exchanges length-prefixed binary messages directly over the socket. There is no HTTP in the agent-facing protocol — only TLS handshake metadata (JA3/JA4 fingerprints) is visible to network inspection.

The design is similar to [Sliver's mTLS implant](https://github.com/BishopFox/sliver).

## Architecture

Two Go binaries run inside the `mtls` Docker container:

| Binary | Role |
|---|---|
| `main` (PID 1) | MythicContainer SDK process — registers the C2 profile with Mythic via RabbitMQ, handles config checks, OPSEC checks, and container lifecycle |
| `mythic_mtls_server` | The actual mTLS listener (port 8443) + internal cert API (port 8444). Accepts agent connections, forwards messages to Mythic's `/agent_message` HTTP API |

### File Layout

```
mtls/
├── config.json                          # Mythic install manifest
├── C2_Profiles/mtls/
│   ├── Dockerfile                       # Multi-stage: golang:1.23 → alpine
│   ├── Makefile                         # Builds both binaries
│   ├── main.go                          # MythicContainer entry point
│   ├── mtls/
│   │   ├── c2functions/
│   │   │   └── builder.go              # C2 profile parameters, config check, OPSEC, IOC
│   │   ├── c2_code/
│   │   │   ├── config.json             # Listener config (port, certs, debug)
│   │   │   ├── main.go                 # Server entry point
│   │   │   └── server/
│   │   │       ├── config.go           # Config loading
│   │   │       └── listener.go         # TLS listener, message framing, Mythic forwarding, cert API, PKI generation
│   │   └── mythicGraphql/              # Generated GraphQL client
```

## Connection Flow

```
Agent                          mtls container                   Mythic Server
    │                              │                                │
    │─── TCP connect :8443 ───────>│                                │
    │<── TLS handshake (mTLS) ────>│                                │
    │   server cert ◄─► client cert│                                │
    │                              │                                │
    │─── [4B len][payload] ───────>│─── HTTP POST ─────────────────>│
    │                              │   mythic_server:17443           │
    │                              │   Header: mythic: mtls          │
    │                              │<── HTTP response ──────────────│
    │<── [4B len][response] ──────│                                │
    │                              │                                │
    │   (persistent connection)    │                                │
```

### Step by step

1. **Server startup**: auto-generates CA cert + server cert (ECDSA P-384) if not present
2. **TLS listener**: `tls.Listen("tcp", "0.0.0.0:8443", tlsConfig)` with `RequireAndVerifyClientCert`
3. **Agent connects**: TCP → TLS handshake with mutual certificate verification
4. **Agent sends**: `[4-byte big-endian length][Mythic agent message bytes]`
5. **Server forwards**: HTTP POST to `http://mythic_server:17443/agent_message` with header `mythic: mtls`
6. **Server responds**: `[4-byte big-endian length][Mythic response bytes]`
7. **Connection stays open** — repeat from step 4 until disconnect

## Message Protocol

```
┌───────────┬──────────────────────────────┐
│ 4 bytes   │ N bytes                      │
│ uint32 BE │ payload                      │
│ (length)  │ (Mythic agent message)       │
└───────────┴──────────────────────────────┘
```

- Max message size: 10 MB
- Encoding: same as all Mythic profiles — `UUID + base64(payload)` or `UUID + AES-256-CBC-HMAC(payload)`

## Certificate Management

### Auto-generated PKI (server side)

On first startup, the server generates:
- **CA certificate** (`ca_cert.pem` + `ca_cert.pem.key`) — ECDSA P-384, 10-year validity
- **Server certificate** (`server_cert.pem` + `server_key.pem`) — signed by the CA, 1-year validity, SANs: `127.0.0.1`, `0.0.0.0`, `localhost`

These are stored in the `c2_code/` directory inside the container and persist across restarts via the bind mount.

### Client certificates

When creating a payload in Mythic, the user has two options:

#### Option 1: Auto-generate (default)

Leave the `client_cert_pem`, `client_key_pem`, and `ca_cert_pem` fields **empty**. The builder will:

1. Call `GET http://127.0.0.1:8444/ca` — fetch the CA cert from the mtls container's cert API
2. Generate a new ECDSA P-384 client key locally (via `openssl`)
3. Create a CSR and send it to `POST http://127.0.0.1:8444/sign` — the mtls server signs it with its CA
4. Embed all three PEMs (base64-encoded) into the agent binary at compile time

The cert API runs on port 8444 inside the mtls container. It has a retry mechanism (5 attempts, 2s apart) to handle the case where the config check restarts the internal server.

#### Option 2: User-provided

Paste your own PEM data into the three C2 parameter fields. The builder base64-encodes and embeds them as-is. This is useful when:
- You have an external CA
- You want to pre-generate and track client certificates
- You're using a redirector that terminates TLS

### Manual client cert generation

```bash
# Extract CA from running container
docker exec mtls cat /Mythic/mtls/c2_code/ca_cert.pem > ca_cert.pem
docker exec mtls cat /Mythic/mtls/c2_code/ca_cert.pem.key > ca_key.pem

# Generate client cert
openssl ecparam -name secp384r1 -genkey -noout -out client_key.pem
openssl req -new -key client_key.pem -subj "/O=Mythic mTLS Agent/CN=agent" -out client.csr
openssl x509 -req -in client.csr -CA ca_cert.pem -CAkey ca_key.pem \
  -CAcreateserial -days 3650 -sha384 -out client_cert.pem

# Verify
openssl verify -CAfile ca_cert.pem client_cert.pem
```

## C2 Profile Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `callback_domains` | Array | `["example.com:8443"]` | Host:port targets for the agent |
| `domain_rotation` | Choice | `fail-over` | `fail-over`, `round-robin`, or `random` |
| `failover_threshold` | Number | `5` | Failed attempts before switching domain |
| `callback_interval` | Number | `10` | Sleep interval in seconds |
| `callback_jitter` | Number | `23` | Jitter percentage |
| `encrypted_exchange_check` | Boolean | `true` | RSA key exchange for session key |
| `AESPSK` | Crypto | `aes256_hmac` | Pre-shared AES key |
| `killdate` | Date | +365 days | Agent stop date |
| `client_cert_pem` | String | _(empty)_ | Client certificate PEM (or auto-generate) |
| `client_key_pem` | String | _(empty)_ | Client private key PEM (or auto-generate) |
| `ca_cert_pem` | String | _(empty)_ | CA certificate PEM (or auto-fetch) |

## Server Configuration

`C2_Profiles/mtls/mtls/c2_code/config.json`:

```json
{
    "instances": [
        {
            "port": 8443,
            "server_key_path": "server_key.pem",
            "server_cert_path": "server_cert.pem",
            "client_ca_path": "ca_cert.pem",
            "debug": false,
            "bind_ip": "0.0.0.0"
        }
    ]
}
```

Multiple instances can be configured to listen on different ports with different certificate sets.

## Agent Integration Guide

Any Mythic payload type can support this profile. The following sections describe what an agent must implement.

### 1. Framing Protocol

Open a TLS socket to the server (with client cert, client key, and CA cert loaded) and exchange messages using length-prefixed framing:

```
Send:    [4-byte big-endian length][Mythic agent message bytes]
Receive: [4-byte big-endian length][Mythic response bytes]
```

The connection is persistent — keep it open and reuse it across multiple request/response cycles. Close and reconnect after each sleep interval.

### 2. Certificate Embedding

The builder must pass three PEM values to the agent at build time (e.g. as compile-time constants or embedded resources):

| Value | Description |
|---|---|
| CA certificate PEM | Used to verify the server's certificate |
| Client certificate PEM | Presented during the TLS handshake |
| Client private key PEM | Proves ownership of the client certificate |

At runtime the agent should:
1. Decode the PEM data
2. Configure a TLS context with mutual authentication (verify server cert against CA, present client cert+key)
3. **Avoid writing certs to disk** if possible — or write to temp files and delete immediately after loading into memory

### 3. Builder Integration

In the payload builder:

1. Read the three C2 parameters (`client_cert_pem`, `client_key_pem`, `ca_cert_pem`) from the build environment
2. If **all three are provided** — use them as-is (user-provided certs)
3. If **any are empty** — call the mtls container's cert API to auto-generate:
   - `GET http://127.0.0.1:8444/ca` → fetch CA cert PEM
   - Generate an ECDSA P-384 client key + CSR locally (e.g. via `openssl`)
   - `POST http://127.0.0.1:8444/sign` with CSR body → receive signed client cert PEM
   - Retry up to 5 times with 2s delay (cert API may be restarting after config check)
4. Base64-encode each PEM and pass to the agent compiler as build-time constants

### 4. Agent Capabilities

Add `"mtls"` to the `c2` array in `agent_capabilities.json`.

### 5. Domain Rotation

Parse `callback_domains` as a JSON array of `"host:port"` strings. Implement the selected `domain_rotation` strategy:
- **fail-over**: Use first domain until `failover_threshold` consecutive failures, then switch
- **round-robin**: Rotate through domains sequentially
- **random**: Pick a random domain each time

### 6. Agent Lifecycle

1. Initialize profile → parse domains, configure TLS context with embedded certs
2. Key exchange → RSA staging with Mythic (if `encrypted_exchange_check=true`)
3. Checkin → send registration JSON, receive callback UUID
4. Main loop:
   - Send `get_tasking` request
   - Execute tasks, send `post_response` results
   - Close TLS socket
   - Sleep with jitter
   - Open new TLS connection to server

## OPSEC Notes

- **No HTTP fingerprint** — no User-Agent, cookies, headers, URIs, or query parameters
- **Only JA3/JA4** TLS fingerprints visible to inspection
- **Persistent connections** reduce connection-setup noise (fewer SYN packets)
- **Client certs** provide strong mutual authentication — passive MitM cannot inject traffic
- **Certificate pinning** — agent verifies server cert against embedded CA

## Redirector Setup

Since there's no HTTP, standard HTTP redirectors don't work. Use TCP-level passthrough:

**nginx stream:**
```nginx
stream {
    server {
        listen <EXTERNAL_PORT>;
        proxy_pass <C2_SERVER>:<C2_PORT>;
    }
}
```

**socat:**
```bash
socat TCP-LISTEN:<EXTERNAL_PORT>,fork TCP:<C2_SERVER>:<C2_PORT>
```

## Installation

```bash
cd /opt/Mythic
./mythic-cli install folder /path/to/mtls
```

## Troubleshooting

- **Debug log**: `docker exec mtls cat /tmp/mtls_debug.log`
- **Certificate mismatch after rebuild**: Container regenerates CA on every `docker compose up`. Extract new CA and rebuild agent.
- **Cert API connection refused during build**: The config check restarts the internal server. The builder retries up to 5 times with 2s delay.
