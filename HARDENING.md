# RackNerd hardening profile

This branch is intentionally safer and less permissive than upstream.

- VPNGate metadata and profiles are downloaded only over certificate-verified HTTPS.
- OpenVPN profiles use a directive allowlist. Script, plugin, management, filesystem-log,
  compression, file-backed credential, and host-route directives are rejected before OpenVPN starts.
- Every profile endpoint must be the same public numeric IP published in its VPNGate CSV row.
- OpenVPN is launched with `--script-security 0`, `--route-nopull`, TLS 1.2 or newer,
  `remote-cert-tls server`, and the expected `opengw.net` certificate identity.
- Proxy DNS uses certificate-verified DNS-over-HTTPS through `tun0` and fails closed instead
  of falling back to the VPS resolver.
- The Web UI is always restricted to loopback. The HTTP/SOCKS proxy also binds to loopback
  by default; an intentional public proxy requires the explicit `ALLOW_PUBLIC_PROXY=1` opt-in.
- Runtime JSON and credential files are written with mode `0600`; data directories use `0700`.
- The Web UI adds browser security headers, escapes status data, redacts its secret path from
  access logs, throttles repeated failed logins, and limits sessions to 12 hours by default.
- Policy routing uses table `1100` and rule priority `11000` instead of the commonly reused
  table `100`. Only the AimiliVPN `tun0` reverse-path filter is adjusted.
- The installer does not change global `rp_filter` or resolver settings.
- On systemd hosts the service runs as the dedicated `aimilivpn` account with only
  `CAP_NET_ADMIN` and `CAP_NET_RAW`, a read-only system view, and a writable data directory.
- Git updates are restricted to the expected fork and deployment branch, require a clean
  tracked worktree, and allow fast-forward updates only.

VPNGate currently still requires the legacy `AES-128-CBC` data cipher for some volunteer
servers. It remains the last compatibility fallback after the authenticated AEAD ciphers;
do not use volunteer exits for sensitive accounts or plaintext traffic.

Access the loopback-only Web UI from a workstation with an SSH tunnel:

```text
ssh -N -L 8787:127.0.0.1:8787 root@VPS
```

Then open the generated secret-path URL under `http://127.0.0.1:8787/`.

The local proxy remains available to Xray at `127.0.0.1:7928`. Configure it only for
selected outbound routing rules; VPNGate volunteer exits are not suitable for sensitive
accounts or plaintext traffic.
