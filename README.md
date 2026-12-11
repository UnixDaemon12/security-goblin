# Security Goblin

![Security Goblin penguin](docs/branding/security-goblin.svg)

Security Goblin is a self-hosted security event monitor for homelabs. It
collects logs from Linux, UniFi, Proxmox VE, pfSense and OPNsense, groups
related detections into incidents, and shows events and source coverage in
a web UI. It does not change firewalls or block traffic automatically.

**Status:** Private development snapshot for code review and architecture
mapping. This is not a release or a production deployment recommendation.

## Try it locally with Docker Compose

1. Clone this repository and enter the checkout.
2. Create a fresh key for this installation. Keep it out of Git and back it
   up separately from app data.

   ```sh
   mkdir -p -m 0700 secrets
   (umask 077; head -c 32 /dev/urandom | base64 > secrets/aegis_master_key)
   sudo chown 65532:65532 secrets/aegis_master_key
   sudo chmod 0400 secrets/aegis_master_key
   ```

3. For a browser running on the Docker host only, uncomment
   `AEGIS_ALLOW_HTTP: "1"` in [compose.yaml](compose.yaml) and keep port
   `8743` published to `127.0.0.1`. For access from another machine, do
   not enable HTTP sign-in. Use an HTTPS reverse proxy and configure
   `AEGIS_TRUSTED_PROXIES` with its address as seen by the container.
4. Build and start the service, then print its one-time setup code.

   ```sh
   docker compose up -d --build
   docker compose exec security-goblin /aegis setup-code
   ```

5. Open `http://127.0.0.1:8743/setup` (or the proxy's HTTPS URL) and use
   the code to create the first admin account. Add a source under
   **Settings → Sources** before forwarding logs. The shipped Compose file
   binds all host ports to loopback. If forwarding from other devices,
   publish only the required syslog ports on a trusted interface.
   Prefer authenticated TLS where supported; UDP syslog does not
   authenticate the sender.

Check liveness with `docker compose ps` and detection health with
`docker compose exec security-goblin /aegis healthcheck --detection`.
A quiet dashboard is not proof that nothing happened; review source coverage.

## Build or install on Linux

Use Go 1.27.4 or newer on the Linux host. For a systemd installation, run:

```sh
CGO_ENABLED=0 go build -trimpath -o ./aegis ./cmd/aegis
checksum=$(sha256sum ./aegis | cut -d ' ' -f 1)
sudo bash packaging/install-linux.sh --system ./aegis "$checksum"
sudo systemctl start security-goblin
sudo env AEGIS_DATA_DIR=/var/lib/security-goblin /usr/local/bin/aegis setup-code
```

Open `http://127.0.0.1:8743/setup` from that host to finish setup. The
service uses its own account and stores data under
`/var/lib/security-goblin`. Configuration is in
`/etc/security-goblin/aegis.env`. See
[the service unit](packaging/security-goblin.service) and
[the installer](packaging/install-linux.sh) for the shipped defaults.

## Webhook signatures

Outgoing notifications carry three headers: `X-SG-Event` (the event type),
`X-SG-Delivery` (a delivery id, the same on every retry of one event) and
`X-SG-Signature`, keyed with the signing secret from
**Settings → Notifications**:

```
X-SG-Signature: t=<unix seconds>,v1=<hex>,v2=<hex>
v1 = HMAC-SHA256(secret, "<t>." + body)
v2 = HMAC-SHA256(secret, "v2.<t>.<X-SG-Delivery>." + body)
```

`v2` also covers the delivery id, so a captured request cannot be resent
under a new `X-SG-Delivery` value to get past a receiver's duplicate check.
Delivery ids are 1 to 64 ASCII letters, digits, `-` or `_` (today 32 hex
characters). A receiver should:

1. reject a header over 256 bytes, a field without `=`, or any field that
   appears twice, and ignore fields it does not know;
2. reject a `t` more than a few minutes from its own clock;
3. compute `v2` from the raw body and the received `X-SG-Delivery` value and
   compare it in constant time (ignore `v1` when `v2` is present);
4. drop a delivery id it has already processed (deliveries are at least
   once).

```python
import hashlib, hmac, time

def verify(secret: bytes, sig: str, delivery: str, body: bytes, tolerance=300) -> bool:
    if len(sig) > 256 or not (0 < len(delivery) <= 64) or not all(
        c.isascii() and (c.isalnum() or c in "-_") for c in delivery
    ):
        return False
    fields = {}
    for part in sig.split(","):
        k, sep, v = part.partition("=")
        if not sep or not k or k in fields:
            return False
        fields[k] = v
    t, v2 = fields.get("t", ""), fields.get("v2")
    if not (t.isascii() and t.isdigit()) or abs(time.time() - int(t)) > tolerance or v2 is None:
        return False
    want = hmac.new(secret, f"v2.{t}.{delivery}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want.encode(), v2.encode())
```

Go receivers can use `notify.VerifyDelivery`, which requires `v2` and rejects
a header that has only `v1` (otherwise anyone could strip `v2` from a captured
request and resend it under a new id). `v1` is still sent so that
existing receivers keep working, but it does not cover the delivery id and
may be dropped in a later release; move receivers to `v2`. A receiver that
only accepts a header with exactly the `t` and `v1` fields will reject the
new header and must be updated.

## License

[AGPL-3.0-or-later](LICENSE). The bundled BIP39 word list has its own
[license and notice](internal/kit/LICENSE-BIP39).
