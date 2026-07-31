import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


_test_data = tempfile.TemporaryDirectory()
os.environ["VPNGATE_DATA_DIR"] = _test_data.name
os.environ["UI_HOST"] = "::"
os.environ["ALLOW_PUBLIC_UI"] = "1"

import vpngate_manager as manager
import proxy_server


SAFE_CONFIG = """\
client
dev tun
proto udp
remote 8.8.8.8 1194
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
<cert>
-----BEGIN CERTIFICATE-----
test
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
test
-----END PRIVATE KEY-----
</key>
"""


class SecurityTests(unittest.TestCase):
    def test_public_ui_is_forced_to_loopback(self):
        self.assertEqual(manager.UI_HOST, "127.0.0.1")

    def test_safe_vpngate_profile_is_accepted(self):
        manager.validate_openvpn_config(SAFE_CONFIG)
        manager.validate_vpngate_endpoint(SAFE_CONFIG, "8.8.8.8")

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
        self.assertEqual(command[command.index("--remote-cert-tls") + 1], "server")
        x509_index = command.index("--verify-x509-name")
        self.assertEqual(command[x509_index + 1 : x509_index + 3], ["opengw.net", "name"])
        self.assertEqual(command[command.index("--tls-version-min") + 1], "1.2")
        self.assertEqual(command[command.index("--allow-compression") + 1], "no")
        self.assertNotIn("--capath", command)
        cipher_option = "--data-ciphers" if "--data-ciphers" in command else "--ncp-ciphers"
        ciphers = command[command.index(cipher_option) + 1].split(":")
        self.assertEqual(ciphers[-1], "AES-128-CBC")

    def test_profile_cannot_override_identity_or_read_host_files(self):
        cases = (
            "remote-cert-tls client\n",
            "verify-x509-name attacker.example name\n",
            "key /etc/shadow\n",
            "auth-user-pass /etc/shadow\n",
            "compress lz4\n",
        )
        for directive in cases:
            with self.subTest(directive=directive), self.assertRaises(ValueError):
                manager.validate_openvpn_config(SAFE_CONFIG + directive)

    def test_profile_remote_is_bound_to_public_csv_ip(self):
        with self.assertRaises(ValueError):
            manager.validate_vpngate_endpoint(SAFE_CONFIG, "1.1.1.1")
        private_profile = SAFE_CONFIG.replace("8.8.8.8", "127.0.0.1")
        with self.assertRaises(ValueError):
            manager.validate_vpngate_endpoint(private_profile, "127.0.0.1")

    def test_proxy_dns_failure_never_uses_system_resolver(self):
        with (
            mock.patch.object(proxy_server, "resolve_dns_over_tun0", return_value=None),
            mock.patch.object(proxy_server.socket, "getaddrinfo") as system_resolver,
            self.assertRaises(OSError),
        ):
            proxy_server.create_connection(("example.com", 443), timeout=1)
        system_resolver.assert_not_called()

    def test_dns_response_is_bound_to_transaction_and_question(self):
        tx_id = b"\x12\x34"
        _, question = proxy_server._dns_question("example.com", 1, tx_id)
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
        response = tx_id + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question + answer
        self.assertEqual(proxy_server._parse_dns_answer(response, tx_id, question, 1), "1.2.3.4")
        self.assertIsNone(proxy_server._parse_dns_answer(response, b"\x99\x99", question, 1))

    def test_installer_uses_limited_service_account_and_safe_updates(self):
        installer = (Path(__file__).parent / "install.sh").read_text(encoding="utf-8")
        self.assertIn("User=${SERVICE_USER}", installer)
        self.assertIn("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW", installer)
        self.assertIn("ProtectSystem=strict", installer)
        self.assertIn('git merge --ff-only "origin/${DEPLOY_BRANCH}"', installer)
        self.assertIn('if [ "$AUTH_WAS_CREATED" = "y" ]; then', installer)
        self.assertIn("升级时不显示", installer)
        self.assertNotIn("git reset --hard", installer)
        self.assertNotIn("git fetch --all", installer)

    def test_runtime_does_not_rewrite_global_resolver(self):
        utilities = (Path(__file__).parent / "vpn_utils.py").read_text(encoding="utf-8")
        self.assertNotIn('open("/etc/resolv.conf", "a"', utilities)
        proxy_source = (Path(__file__).parent / "proxy_server.py").read_text(encoding="utf-8")
        self.assertNotIn("socket.SOCK_DGRAM", proxy_source)
        self.assertNotIn("socket.getaddrinfo", proxy_source)


if __name__ == "__main__":
    unittest.main()
