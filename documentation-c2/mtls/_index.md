+++
title = "mtls"
chapter = false
weight = 5
+++

## Overview
This C2 profile provides mutual TLS (mTLS) communication using **raw TLS sockets** — no HTTP layer.
Both the server and agent authenticate each other using X.509 certificates during the TLS handshake.
Messages are exchanged over a persistent TLS connection using simple length-prefixed framing.

This is similar in design to Sliver's mTLS implementation: a raw TLS tunnel with binary message framing,
without any HTTP overhead or fingerprint.

## Architecture

Two Go binaries run inside the `mtls` Docker container:

| Binary | Role |
|---|---|
| `main` (PID 1) | MythicContainer SDK process — registers the C2 profile with Mythic via RabbitMQ, handles config checks, OPSEC checks, and container lifecycle |
| `mythic_mtls_server` | The actual mTLS listener (port 8443) + internal cert API (port 8444). Accepts agent connections, forwards messages to Mythic's `/agent_message` HTTP API |

## How It Works

1. Server auto-generates CA cert + server cert (ECDSA P-384) on first startup if not present
2. TLS listener starts with `RequireAndVerifyClientCert`
3. Agent opens a TCP connection and completes mutual TLS handshake
4. Agent sends: `[4-byte big-endian length][Mythic agent message bytes]`
5. Server forwards via HTTP POST to Mythic's `/agent_message` API with header `mythic: mtls`
6. Server sends response: `[4-byte big-endian length][Mythic response bytes]`
7. Connection stays open — repeat from step 4 until disconnect

Max message size: **10 MB**. Encoding follows standard Mythic conventions: `UUID + base64(payload)` or `UUID + AES-256-CBC-HMAC(payload)`.

## Unique Features

### Raw TLS Sockets (No HTTP)
Unlike httpx which uses HTTP over TLS, this profile uses raw TLS sockets with length-prefixed binary message framing.
There are no HTTP headers, URIs, cookies, or query parameters — just TLS-encrypted bytes.

### Mutual TLS Authentication
Both the server and the client must present valid certificates signed by the same CA.
The TLS handshake itself rejects unauthorized connections before any data is exchanged.

### Persistent Connections
Like Sliver's mTLS, connections stay open for the duration of the agent's session.
Messages are exchanged over the same TLS connection, reducing connection-setup noise.

### Automatic Certificate Generation
On first startup, the server automatically generates:
1. A **Certificate Authority** (`ca_cert.pem` + `ca_cert.pem.key`) — ECDSA P-384, 10-year validity
2. A **server certificate** (`server_cert.pem` + `server_key.pem`) — signed by the CA, 1-year validity

The server also runs an internal **cert API on port 8444** for auto-generating client certificates:
- `GET /ca` — returns the CA certificate PEM
- `POST /sign` — accepts a CSR, returns a signed client certificate PEM

### Multiple Callback Domains
Support multiple callback targets with rotation strategies:
* `round-robin` — each request goes to the next host
* `fail-over` — use first host until failure threshold, then switch
* `random` — randomly select a host

## Network Signature
- Appears as **generic TLS traffic** — no HTTP metadata visible
- Only TLS handshake observable (JA3/JA4 fingerprints)
- Persistent connection reduces connection-setup events
- No User-Agent, Content-Type, or other HTTP headers to fingerprint

## C2 Workflow
{{<mermaid>}}
sequenceDiagram
    participant M as Mythic
    participant H as mTLS Container
    participant A as Agent
    Note over A,H: TCP + mTLS Handshake (mutual cert verification)
    Note over A,H: Persistent TLS connection
    loop Message Exchange
        A ->>+ H: [4B len][agent message]
        H ->>+ M: HTTP POST /agent_message
        M -->>- H: response
        H -->>- A: [4B len][response]
    end
{{< /mermaid >}}

## Configuration Options

### C2 Parameters (Payload Build)
| Parameter | Type | Description |
|-----------|------|-------------|
| `callback_domains` | Array | List of host:port targets for raw TLS |
| `domain_rotation` | Choice | How to rotate between domains |
| `failover_threshold` | Number | Failed attempts before switching domains |
| `callback_interval` | Number | Check-in interval in seconds |
| `callback_jitter` | Number | Jitter percentage |
| `encrypted_exchange_check` | Boolean | Perform key exchange |
| `AESPSK` | Choice | Encryption type (aes256_hmac or none) |
| `killdate` | Date | Agent termination date |
| `client_cert_pem` | String | Client certificate PEM. Leave empty to auto-generate |
| `client_key_pem` | String | Client private key PEM. Leave empty to auto-generate |
| `ca_cert_pem` | String | CA certificate PEM. Leave empty to auto-fetch |

### Server Configuration (config.json)
```JSON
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

## Client Certificates

When building a payload, there are two options:

### Option 1: Auto-generate (default)
Leave `client_cert_pem`, `client_key_pem`, and `ca_cert_pem` **empty** in the Mythic UI. The payload builder will:
1. Fetch the CA cert from the mtls container's cert API (`GET http://127.0.0.1:8444/ca`)
2. Generate an ECDSA P-384 client key + CSR locally
3. Send the CSR to `POST http://127.0.0.1:8444/sign` to get a signed client cert
4. Base64-encode all three PEMs and embed them into the agent at compile time

The builder retries up to 5 times with 2s delay in case the cert API is restarting after a config check.

### Option 2: User-provided
Paste raw PEM text into all three fields. The builder uses them as-is. Useful when:
- You have an external CA
- You want to pre-generate and track client certificates
- You're using a redirector that terminates TLS

### Manual generation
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

## Redirector Notes
Raw TLS sockets cannot use HTTP redirectors. Use TCP-level passthrough:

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

## Agent Integration Guide

To add mTLS support to a Mythic payload type:

1. **Framing protocol**: Open a TLS socket (with client cert auth) and exchange `[4-byte big-endian length][payload]` messages. Keep the connection open across request/response cycles; close and reconnect after each sleep interval.
2. **Certificate embedding**: Accept CA cert, client cert, and client key at build time (e.g. as compile-time constants). At runtime, configure a TLS context with mutual auth and avoid writing certs to disk.
3. **Builder integration**: Read `client_cert_pem`, `client_key_pem`, `ca_cert_pem` from C2 params. If all provided, use as-is. If empty, call the cert API (`GET /ca`, `POST /sign` on port 8444) to auto-generate. Base64-encode and pass to the compiler.
4. **Agent capabilities**: Add `"mtls"` to the `c2` array in `agent_capabilities.json`.
5. **Domain rotation**: Parse `callback_domains` as a JSON array of `"host:port"` strings. Implement `fail-over`, `round-robin`, or `random` per the `domain_rotation` parameter.

## Troubleshooting

- **Debug log**: `docker exec mtls cat /tmp/mtls_debug.log`
- **Certificate mismatch after rebuild**: Container regenerates CA on every fresh start. Extract new CA and rebuild agent.
- **Cert API connection refused during build**: The config check restarts the internal server. The builder retries up to 5 times with 2s delay.
