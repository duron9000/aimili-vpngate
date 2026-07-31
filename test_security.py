import base64
import os
import tempfile
import unittest
from pathlib import Path


_test_data = tempfile.TemporaryDirectory()
os.environ["VPNGATE_DATA_DIR"] = _test_data.name
os.environ["UI_HOST"] = "::"
os.environ.pop("ALLOW_PUBLIC_UI", None)

import vpngate_manager as manager


SAFE_CONFIG = """\
client
dev tun
proto udp
remote 198.51.100.10 1194
resolv-retry infinite
nobind
persist-key
persist-tun
cipher AES-128-CBC
auth SHA1
remote-cert-tls server
verb 3
<ca>
-----BEGIN CERTIFICATE-----
test
-----END CERTIFICATE-----
</ca>
"""


class SecurityTests(unittest.TestCase):
    def test_public_ui_is_forced_to_loopback(self):
        self.assertEqual(manager.UI_HOST, "127.0.0.1")

    def test_safe_vpngate_profile_is_accepted(self):
        manager.validate_openvpn_config(SAFE_CONFIG)

    def test_config_decoder_validates_base64_and_profile(self):
        encoded = base64.b64encode(SAFE_CONFIG.encode()).decode()
        self.assertEqual(manager.decode_config(encoded), SAFE_CONFIG)
        with self.assertRaises(ValueError):
            manager.decode_config("not base64")

    def test_code_execution_and_host_route_directives_are_rejected(self):
        dangerous = (
            "script-security 2\n"
            "up /bin/sh\n"
            "plugin /tmp/evil.so\n"
            "route 0.0.0.0 0.0.0.0\n"
        )
        for line in dangerous.splitlines():
            with self.subTest(line=line), self.assertRaises(ValueError):
                manager.validate_openvpn_config(SAFE_CONFIG + line + "\n")

    def test_openvpn_command_forces_script_security_zero(self):
        config_path = Path(_test_data.name) / "safe.ovpn"
        config_path.write_text(SAFE_CONFIG, encoding="utf-8")
        command = manager.openvpn_command(str(config_path), route_nopull=True)
        index = command.index("--script-security")
        self.assertEqual(command[index + 1], "0")
        self.assertIn("--route-nopull", command)


if __name__ == "__main__":
    unittest.main()
