# oci-egress-guard

Monthly egress guard for OCI Always Free (9.2 TB / month safety margin).

Runs as a privileged, host-network Podman container. Tracks `tx_bytes` from the
default-route interface, keeps a monthly counter in `/var/lib/egress-guard`, and
when the limit is reached installs an `inet egress_guard` nftables table that
allows SSH and the OCI metadata service, RSTs all other TCP and drops UDP
(including forwarded traffic). `systemctl stop` removes the table (fail-open).

Env: `LIMIT`, `WEBHOOK`, `INTERVAL` (seconds, default 30).

Image: `ghcr.io/chaosoffire-private/oci-egress-guard:latest`
