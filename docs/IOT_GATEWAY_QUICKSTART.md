# KeyRack as an IoT Gateway KMS

## Overview

KeyRack runs natively on ARM64 Linux, making it a lightweight local Key Management
Service for IoT deployments. A Raspberry Pi on the edge network becomes the
cryptographic authority for all connected sensors and actuators.

**Architecture at a glance:**

```
┌──────────────┐        REST / gRPC        ┌────────────────┐
│  IoT Sensor  │ ──────────────────────────▶│                │
├──────────────┤                            │   KeyRack on   │
│  IoT Sensor  │ ──────────────────────────▶│  Raspberry Pi  │
├──────────────┤                            │                │
│  Actuator    │ ──────────────────────────▶│  (gateway)     │
└──────────────┘                            └────────────────┘
```

- Sensors and devices call KeyRack's REST or gRPC API to encrypt/decrypt data.
- Audit events go to a local file (or a NATS subject).

## Prerequisites

| Requirement | Details |
|-------------|---------|
| Hardware | Raspberry Pi 4 or 5 (ARM64) |
| OS | Raspberry Pi OS 64-bit, or Ubuntu Server 24.04+ |
| Runtime | Docker (recommended) **or** Rust 1.80+ toolchain |
| Network | IP connectivity between Pi and IoT devices |

Ensure the Pi is reachable from your sensor network (e.g. static IP or mDNS).

CI does not run this guide. Its configuration, routes and fields were checked
against the 0.5.0 source, which the image tag below pins.

## Option A: Docker (recommended)

```bash
# Pull the multi-arch release image (includes ARM64)
docker pull ghcr.io/keyrack-io/keyrack-core:0.5.0

# Create directories
mkdir -p ~/keyrack/{config,data}

# Write configuration
cat > ~/keyrack/config/config.yaml << 'EOF'
grpc_addr: "0.0.0.0:50051"
rest_addr: "0.0.0.0:8080"
# Try-it configuration: keys and their records live in memory and are
# lost when the container restarts. See "Keeping keys across restarts".
storage:
  type: memory
provider:
  type: software
pdp:
  type: always_allow
audit:
  type: file
  path: /data/audit.log
authn:
  type: bootstrap_token
  max_age_secs: 3600
EOF

# Run KeyRack
docker run -d \
  --name keyrack \
  --restart unless-stopped \
  -p 50051:50051 \
  -p 8080:8080 \
  -v ~/keyrack/config:/etc/keyrack:ro \
  -v ~/keyrack/data:/data \
  -e KMS_BOOTSTRAP_TOKEN=my-secret-token \
  ghcr.io/keyrack-io/keyrack-core:0.5.0
```

The image reads its configuration from `/etc/keyrack/config.yaml`
(`KEYRACK_CONFIG`). The bootstrap token is accepted for `max_age_secs`
(here 3600 seconds) after the service starts, then refused until the service
restarts: it is for first setup, not for devices that run all day. See
[Security considerations](#security-considerations).

Verify it started:

```bash
docker logs keyrack --tail 5
```

## Option B: Native build

Building directly on the Pi avoids Docker overhead (~30 MB less RAM).

```bash
# Install Rust (if not already present)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env

# Clone and build
git clone https://github.com/KeyRack-io/KeyRack-Core.git
cd KeyRack-Core
cargo build --release -p keyrack-service

# Copy binary
sudo cp target/release/keyrack-service /usr/local/bin/

# Create directories and the config (the Option A YAML, audit under /var/lib/keyrack)
sudo mkdir -p /etc/keyrack /var/lib/keyrack
sudo tee /etc/keyrack/config.yaml >/dev/null << 'EOF'
grpc_addr: "0.0.0.0:50051"
rest_addr: "0.0.0.0:8080"
# Try-it configuration: keys and their records live in memory and are
# lost when the service restarts. See "Keeping keys across restarts".
storage:
  type: memory
provider:
  type: software
pdp:
  type: always_allow
audit:
  type: file
  path: /var/lib/keyrack/audit.log
authn:
  type: bootstrap_token
  max_age_secs: 3600
EOF
sudo chmod 0644 /etc/keyrack/config.yaml

# Keep the bootstrap token out of the world-readable unit file:
# create the file root-only first, then write the token into it
sudo install -m 0600 -o root -g root /dev/null /etc/keyrack/bootstrap.env
echo 'KMS_BOOTSTRAP_TOKEN=my-secret-token' | sudo tee /etc/keyrack/bootstrap.env >/dev/null
```

The config holds no secret and stays root-owned and readable. The token file is
readable only by root; systemd reads it before starting the service.

The service reads its configuration file from the `KEYRACK_CONFIG`
environment variable; it has no `--config` flag.

To run as a systemd service:

```ini
# /etc/systemd/system/keyrack.service
[Unit]
Description=KeyRack KMS
After=network.target

[Service]
Type=simple
EnvironmentFile=/etc/keyrack/bootstrap.env
Environment=KEYRACK_CONFIG=/etc/keyrack/config.yaml
ExecStart=/usr/local/bin/keyrack-service
Restart=on-failure
User=keyrack

[Install]
WantedBy=multi-user.target
```

```bash
# The service account writes only the audit log under /var/lib/keyrack
sudo useradd -r -s /usr/sbin/nologin keyrack
sudo chown -R keyrack:keyrack /var/lib/keyrack
sudo systemctl daemon-reload
sudo systemctl enable --now keyrack
```

**Cross-compile from a faster machine** (optional):

```bash
# On your dev machine (x86_64 Linux or macOS with cross installed)
cargo install cross
cross build --release --target aarch64-unknown-linux-gnu -p keyrack-service
scp target/aarch64-unknown-linux-gnu/release/keyrack-service pi@raspberrypi:/usr/local/bin/
```

## Quick test

```bash
# Health check: HTTP 200 when storage and provider are usable
curl -i http://localhost:8080/healthz

# Create a key for sensor data encryption; the response's "lid" is the key ID
curl -X POST http://localhost:8080/v1/keys \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer my-secret-token" \
  -d '{"key_spec": "AES_256", "description": "sensor-data-key"}'

# Encrypt a payload (base64 plaintext); the response has "ciphertext_blob"
curl -X POST http://localhost:8080/v1/keys/{KEY_ID}/actions-encrypt \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer my-secret-token" \
  -d '{"plaintext": "dGVtcGVyYXR1cmU9MjIuNQ=="}'

# Decrypt it back; the response's "plaintext" is base64
curl -X POST http://localhost:8080/v1/keys/{KEY_ID}/actions-decrypt \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer my-secret-token" \
  -d '{"ciphertext_blob": "<ciphertext_blob-from-above>"}'
```

Replace `{KEY_ID}` with the `lid` returned by the create-key call.

## Python sensor example

A complete working example lives at [`examples/iot-sensor/sensor.py`](../examples/iot-sensor/sensor.py).

```bash
pip install requests
python examples/iot-sensor/sensor.py --keyrack-url http://raspberrypi:8080
```

The script simulates a temperature sensor that encrypts readings before storing
them locally, then decrypts on demand for display (`--decrypt`). It writes two
files in the directory you run it from: `encrypted_readings.json` (the
ciphertexts) and `keyrack_key_id` (the ID of the key that made them). Run it
from the same directory each time and keep both files together: `--decrypt`
reads the saved key ID, and works only while the KeyRack instance still holds
that key. With the try-it configuration, a KeyRack restart loses the key, and
the stored readings can no longer be decrypted. Delete both files to start
over with a new key. See the file for full usage.

## Keeping keys across restarts

The configuration above keeps everything in memory. The `software` provider
holds key material only in process memory, so by default KeyRack refuses to
start with `software` and persistent storage (SQLite or PostgreSQL): the
records would survive a restart but their keys would not. The development-only
setting `dev_only_allow_ephemeral_provider_with_persistent_metadata: true`
overrides that refusal and accepts the loss; do not use it on a gateway. To keep keys across restarts, pair
persistent storage with a durable provider:

- **PKCS#11** with a file-backed SoftHSM token on a native install, following
  [SoftHSM](SOFTHSM.md). The container image does not include SoftHSM.
- **Vault Transit**, following the [operator guide](OPERATOR.md), including
  its section on backing up metadata and Vault together.

## Security considerations

| Area | Recommendation |
|------|----------------|
| Authentication | The bootstrap token is accepted only for `max_age_secs` after the service starts (default 900). Use it for first setup, then JWT or mTLS for devices. |
| Storage | With persistent storage, keep the SQLite database on encrypted storage (for example LUKS/dm-crypt). |
| Audit | Enable file-based audit logging; forward logs to a central SIEM via syslog or NATS. |
| Network | Segment the sensor VLAN from the KMS management interface. Only expose port 8080/50051 to the sensor subnet. |
| Key material | The `software` provider holds key bytes in process memory (not in the DB), and they are lost on restart. For keys that survive restarts, see [Keeping keys across restarts](#keeping-keys-across-restarts). |
| Updates | Pin the Docker image tag to a specific version; subscribe to KeyRack security advisories. |

## Next steps

- **Key rotation**: Use `RotateKey` or set rotation policies (`SetKeyRotationPolicy`); automatic scheduling is not implemented in 0.5.0.
- **Audit streaming**: Point audit output at a NATS subject for real-time monitoring
  and alerting on anomalous access patterns.
- **Cedar policies**: Replace `always_allow` with fine-grained Cedar policies that
  restrict which device identities can access which keys.
