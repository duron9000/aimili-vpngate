"""Check the current VPNGate feed against the hardened profile allowlist."""

import os
import tempfile


with tempfile.TemporaryDirectory() as data_dir:
    os.environ["VPNGATE_DATA_DIR"] = data_dir
    import vpngate_manager as manager

    rows = manager.parse_vpngate_rows(manager.fetch_api_text())
    accepted = 0
    rejected: list[str] = []
    for row in rows[:100]:
        try:
            config = manager.decode_config(row.get("OpenVPN_ConfigData_Base64", ""))
            manager.validate_vpngate_endpoint(config, row.get("IP", ""))
            accepted += 1
        except Exception as exc:
            rejected.append(str(exc))

    print(
        {
            "rows_checked": min(100, len(rows)),
            "accepted": accepted,
            "rejected": len(rejected),
            "reasons": sorted(set(rejected))[:10],
        }
    )
