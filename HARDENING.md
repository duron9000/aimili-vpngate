# RackNerd hardening profile

This branch is intentionally safer and less permissive than upstream.

- VPNGate metadata and profiles are downloaded only over certificate-verified HTTPS.
- OpenVPN profiles use a directive allowlist. Script, plugin, management, filesystem-log,
  and host-route directives are rejected before OpenVPN starts.
- OpenVPN is also launched with `--script-security 0` and `--route-nopull`.
- The Web UI and HTTP/SOCKS proxy bind to loopback by default. Public binding requires an
  explicit `ALLOW_PUBLIC_UI=1` or `ALLOW_PUBLIC_PROXY=1` opt-in.
- Runtime JSON and credential files are written with mode `0600`; data directories use `0700`.
- The Web UI adds browser security headers and throttles repeated failed logins.
- Policy routing uses table `1100` and rule priority `11000` instead of the commonly reused
  table `100`. Only the AimiliVPN `tun0` reverse-path filter is adjusted.
- The installer does not change global `rp_filter` settings.

Access the loopback-only Web UI from a workstation with an SSH tunnel:

```text
ssh -N -L 8787:127.0.0.1:8787 root@VPS
```

Then open the generated secret-path URL under `http://127.0.0.1:8787/`.

The local proxy remains available to Xray at `127.0.0.1:7928`. Configure it only for
selected outbound routing rules; VPNGate volunteer exits are not suitable for sensitive
accounts or plaintext traffic.
