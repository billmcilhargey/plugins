#
# Copyright (C) 2026 Bill Mcilhargey
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
# INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
# OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.
#

import csv
import importlib.util
import io
import json
import os
import shutil
import socket
import ssl
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src/opnsense/scripts/OPNsense/speedtest/speedtest.py"
RUNTIME = ROOT / "tests/.runtime"
SPEC = importlib.util.spec_from_file_location("opnsense_speedtest", SCRIPT)
SPEEDTEST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPEEDTEST)


class SpeedtestTest(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(RUNTIME, ignore_errors=True)
        RUNTIME.mkdir(parents=True)
        SPEEDTEST.STATE_DIR = str(RUNTIME / "state")
        SPEEDTEST.RUN_DIR = str(RUNTIME / "run")
        SPEEDTEST.HISTORY_FILE = os.path.join(SPEEDTEST.STATE_DIR, "history.csv")
        SPEEDTEST.TARGET_CACHE_FILE = os.path.join(SPEEDTEST.STATE_DIR, "targets.json")
        SPEEDTEST.PROGRESS_FILE = os.path.join(SPEEDTEST.RUN_DIR, "progress.json")
        SPEEDTEST.LOCK_FILE = os.path.join(SPEEDTEST.RUN_DIR, "run.lock")

    def tearDown(self):
        shutil.rmtree(RUNTIME, ignore_errors=True)

    def test_provider_registry_contains_only_poc_providers(self):
        self.assertEqual(set(SPEEDTEST.PROVIDERS), {"cloudflare", "librespeed"})
        for provider in SPEEDTEST.PROVIDERS.values():
            self.assertTrue(provider["dataDisclosure"])
            self.assertTrue(provider["privacy"])
            self.assertTrue(provider["terms"])

    def test_url_validation_rejects_unsafe_values(self):
        self.assertEqual(
            SPEEDTEST.normalize_http_url("https://example.net:443/speed/"),
            "https://example.net:443/speed",
        )
        for value in (
            "file:///conf/config.xml",
            "https://user:secret@example.net/",
            "https://example.net/path?query=1",
            "https://example.net/#fragment",
            "https://example.net\\evil",
        ):
            self.assertEqual(SPEEDTEST.normalize_http_url(value), "")
        self.assertTrue(SPEEDTEST.normalize_http_url("http://[2606:4700:4700::1111]/"))
        self.assertEqual(
            SPEEDTEST.normalize_http_url("//speed.example.net/backend"),
            "https://speed.example.net/backend",
        )

    def test_relative_endpoint_rejects_external_paths(self):
        self.assertEqual(
            SPEEDTEST.relative_endpoint("https://example.net/base", "/backend/garbage.php"),
            "https://example.net/base/backend/garbage.php",
        )
        with self.assertRaises(SPEEDTEST.SpeedtestError):
            SPEEDTEST.relative_endpoint("https://example.net", "https://evil.invalid/x")
        with self.assertRaises(SPEEDTEST.SpeedtestError):
            SPEEDTEST.relative_endpoint("https://example.net", "//evil.invalid/x")

    def test_librespeed_catalog_normalization_uses_public_cache_shape(self):
        target = SPEEDTEST.normalize_librespeed_target(
            {
                "id": 42,
                "name": "Test server",
                "location": "Test",
                "server": "https://speed.example.net/",
                "dlURL": "custom/download",
            }
        )
        self.assertEqual(target["id"], "public-42")
        self.assertEqual(target["source"], "public")
        self.assertEqual(target["downloadPath"], "custom/download")
        self.assertNotIn("query", target)
        self.assertIsNone(
            SPEEDTEST.normalize_librespeed_target(
                {
                    "id": "unsafe",
                    "server": "https://speed.example.net",
                    "dlURL": "https://other.example.net/download",
                }
            )
        )

        duplicate_id = SPEEDTEST.normalize_librespeed_target(
            {"id": "unsafe id/42", "server": "https://speed.example.net"}
        )
        self.assertEqual(duplicate_id["id"], "public-unsafe-id-42")
        self.assertIsNone(
            SPEEDTEST.normalize_librespeed_target(
                {"id": "private", "server": "http://127.0.0.1/speedtest"}
            )
        )
        relative_scheme = SPEEDTEST.normalize_librespeed_target(
            {"id": "relative", "server": "//speed.example.net/backend/"}
        )
        self.assertEqual(relative_scheme["baseUrl"], "https://speed.example.net/backend")
        self.assertIsNone(
            SPEEDTEST.normalize_librespeed_target(
                {"id": "link-local", "server": "http://169.254.10.1/speedtest"}
            )
        )

    def test_public_addresses_must_all_be_global(self):
        with mock.patch.object(
            SPEEDTEST.socket,
            "getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.20", 443))
            ],
        ):
            with self.assertRaisesRegex(SPEEDTEST.SpeedtestError, "non-global"):
                SPEEDTEST.public_address("speed.example", 443)
        with mock.patch.object(
            SPEEDTEST.socket,
            "getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
            ],
        ):
            self.assertEqual(
                SPEEDTEST.public_address("speed.example", 443), ["8.8.8.8"]
            )

    def test_strict_redirects_and_opener(self):
        original = "https://speed.example.net/base/"
        redirects = SPEEDTEST.NoRedirectHandler()
        request = urllib.request.Request(original)
        with self.assertRaisesRegex(SPEEDTEST.SpeedtestError, "redirects are not permitted"):
            redirects.redirect_request(
                request, mock.Mock(), 302, "Found", {}, "https://evil.example.net/"
            )
        with self.assertRaisesRegex(SPEEDTEST.SpeedtestError, "redirects are not permitted"):
            redirects.redirect_request(
                request, mock.Mock(), 302, "Found", {}, "http://speed.example.net/"
            )
        with self.assertRaisesRegex(SPEEDTEST.SpeedtestError, "redirects are not permitted"):
            redirects.redirect_request(
                request, mock.Mock(), 302, "Found", {}, "https://speed.example.net/next"
            )
        opener = SPEEDTEST.strict_opener(original)
        proxy_handlers = [
            handler
            for handler in opener.handlers
            if isinstance(handler, SPEEDTEST.NoProxyHandler)
        ]
        self.assertEqual(proxy_handlers[0].proxies, {})
        self.assertFalse(
            any(
                type(handler) in (urllib.request.HTTPHandler, urllib.request.HTTPSHandler)
                for handler in opener.handlers
            )
        )
        self.assertTrue(
            any(isinstance(handler, SPEEDTEST.RejectFTPHandler) for handler in opener.handlers)
        )

    def test_https_handler_supports_appliance_connection_signature(self):
        original = "https://speed.example.net/base/"
        request = urllib.request.Request(original)
        request.timeout = 5
        constructed = {}

        class StopBeforeNetwork(Exception):
            pass

        class ApplianceHTTPSConnection:
            def __init__(self, host, address, timeout, context):
                constructed.update(
                    host=host,
                    address=address,
                    timeout=timeout,
                    context=context,
                )

            def set_debuglevel(self, level):
                pass

            def request(self, *args, **kwargs):
                raise StopBeforeNetwork()

            def close(self):
                pass

        handler = SPEEDTEST.StrictHTTPSHandler(require_public=True)
        with mock.patch.object(
            SPEEDTEST, "PinnedHTTPSConnection", ApplianceHTTPSConnection
        ), mock.patch.object(
            SPEEDTEST,
            "public_destination",
            return_value=["8.8.8.8"],
        ):
            with self.assertRaises(StopBeforeNetwork):
                handler.https_open(request)

        self.assertEqual(constructed["host"], "speed.example.net")
        self.assertEqual(constructed["address"], "8.8.8.8")
        self.assertEqual(
            constructed["context"].verify_mode,
            ssl.CERT_REQUIRED,
        )
        self.assertTrue(constructed["context"].check_hostname)

        insecure_context = mock.Mock(
            verify_mode=ssl.CERT_NONE,
            check_hostname=False,
        )
        with mock.patch.object(
            SPEEDTEST.ssl, "create_default_context", return_value=insecure_context
        ), mock.patch.object(handler, "do_open") as do_open:
            with self.assertRaisesRegex(
                SPEEDTEST.SpeedtestError, "certificate verification is unavailable"
            ):
                handler.https_open(request)
        do_open.assert_not_called()

    def test_pinned_connections_override_superclass_connector(self):
        http = SPEEDTEST.PinnedHTTPConnection("speed.example.net", "8.8.8.8")
        https = SPEEDTEST.PinnedHTTPSConnection(
            "speed.example.net", "8.8.8.8", context=ssl.create_default_context()
        )
        self.assertEqual(http._create_connection.__func__, http._create_pinned_connection.__func__)
        self.assertEqual(
            https._create_connection.__func__, https._create_pinned_connection.__func__
        )
        self.assertEqual(https.host, "speed.example.net")

    def test_pinned_https_connection_keeps_hostname_for_tls_sni(self):
        connection = SPEEDTEST.PinnedHTTPSConnection(
            "speed.example.net", "8.8.8.8", context=ssl.create_default_context()
        )
        raw_socket = mock.Mock()
        tls_socket = mock.Mock()
        context = mock.Mock()
        context.wrap_socket.return_value = tls_socket
        connection._context = context
        with mock.patch.object(
            SPEEDTEST.socket, "create_connection", return_value=raw_socket
        ) as create_connection:
            connection.connect()

        create_connection.assert_called_once_with(
            ("8.8.8.8", 443), connection.timeout, None
        )
        context.wrap_socket.assert_called_once_with(
            raw_socket, server_hostname="speed.example.net"
        )
        self.assertIs(connection.sock, tls_socket)

    def test_custom_target_is_selected_from_config_memory(self):
        settings = SPEEDTEST.load_settings(str(RUNTIME / "missing.xml"))
        settings["targets"] = [
            {
                "id": "custom-test",
                "provider": "librespeed",
                "name": "Private",
                "location": "",
                "baseUrl": "https://private.example.net",
                "downloadPath": "",
                "uploadPath": "",
                "pingPath": "",
                "ipPath": "",
                "source": "custom",
            }
        ]
        with mock.patch.object(
            SPEEDTEST,
            "fetch_json",
            return_value=[],
        ), mock.patch.object(
            SPEEDTEST,
            "public_targets",
            side_effect=SPEEDTEST.SpeedtestError("catalog unavailable"),
        ):
            selected = SPEEDTEST.select_target(settings, "librespeed", "custom-test")
        self.assertEqual(selected["id"], "custom-test")

        with mock.patch.object(
            SPEEDTEST,
            "fetch_json",
            return_value=[{"id": 1, "name": "Public", "server": "https://public.example.net"}],
        ):
            selected = SPEEDTEST.select_target(settings, "librespeed", "custom-test")
        self.assertEqual(selected["source"], "custom")

    def test_selected_public_target_is_revalidated_before_use(self):
        settings = SPEEDTEST.load_settings(str(RUNTIME / "missing.xml"))
        public = {
            "id": "public-test",
            "provider": "librespeed",
            "name": "Public",
            "location": "",
            "baseUrl": "https://private.example.net",
            "downloadPath": "",
            "uploadPath": "",
            "pingPath": "",
            "ipPath": "",
            "source": "public",
        }
        with mock.patch.object(SPEEDTEST, "public_targets", return_value=[public]), mock.patch.object(
            SPEEDTEST,
            "public_destination",
            side_effect=SPEEDTEST.SpeedtestError("Public target resolves to a non-global address"),
        ):
            with self.assertRaisesRegex(SPEEDTEST.SpeedtestError, "non-global"):
                SPEEDTEST.select_target(settings, "librespeed", "auto")

    def test_librespeed_cache_is_scoped_to_catalog_url(self):
        settings = SPEEDTEST.load_settings(str(RUNTIME / "missing.xml"))
        first = {
            "id": "public-one",
            "provider": "librespeed",
            "name": "One",
            "baseUrl": "https://one.example.net",
            "downloadPath": "backend/garbage.php",
            "uploadPath": "backend/empty.php",
            "pingPath": "backend/empty.php",
            "ipPath": "backend/getIP.php",
            "source": "public",
        }
        payloads = [
            [
                {
                    "id": "one",
                    "name": "One",
                    "server": first["baseUrl"],
                }
            ],
            [
                {
                    "id": "two",
                    "name": "Two",
                    "server": "https://two.example.net",
                }
            ],
        ]
        with mock.patch.object(SPEEDTEST, "fetch_json", side_effect=payloads) as fetch:
            first_result = SPEEDTEST.public_targets(settings, "librespeed")
            settings["librespeedListUrl"] = "https://catalog.example.net/alternate.json"
            second_result = SPEEDTEST.public_targets(settings, "librespeed")
        self.assertEqual(first_result[0]["id"], "public-one")
        self.assertEqual(second_result[0]["id"], "public-two")
        self.assertEqual(fetch.call_count, 2)
        cache = SPEEDTEST.read_json(SPEEDTEST.TARGET_CACHE_FILE, {})
        self.assertEqual(
            cache["librespeed"]["catalogUrl"],
            settings["librespeedListUrl"],
        )

    def test_config_loads_only_custom_targets(self):
        config = RUNTIME / "config.xml"
        config.write_text(
            """<?xml version="1.0"?>
<opnsense><OPNsense><speedtest>
  <defaultProvider>librespeed</defaultProvider>
  <cloudflareEnabled>0</cloudflareEnabled>
  <librespeedEnabled>1</librespeedEnabled>
  <targets><target uuid="abc123">
    <provider>librespeed</provider><name>Private</name>
    <baseUrl>https://private.example.net</baseUrl>
  </target></targets>
</speedtest></OPNsense></opnsense>""",
            encoding="utf-8",
        )
        settings = SPEEDTEST.load_settings(str(config))
        self.assertEqual(settings["defaultProvider"], "librespeed")
        self.assertFalse(settings["cloudflareEnabled"])
        self.assertEqual(settings["targets"][0]["id"], "custom-abc123")
        self.assertNotIn("servers", settings)

    def test_history_round_trip_statistics_and_csv(self):
        result = {
            "timestamp": "2026-11-30T12:00:00+00:00",
            "provider": "cloudflare",
            "target": "Edge",
            "downloadMbps": 100.25,
            "uploadMbps": 20.5,
            "latencyMs": 12.2,
            "jitterMs": 1.4,
            "clientIp": "192.0.2.1",
            "warnings": ["sample"],
        }
        SPEEDTEST.append_result(result)
        row = SPEEDTEST.read_results(10)[0]
        self.assertEqual(row["downloadMbps"], 100.25)
        self.assertEqual(row["warnings"], ["sample"])
        stats = SPEEDTEST.statistics_result()
        self.assertEqual(stats["samples"], 1)
        self.assertEqual(stats["downloadMbps"]["average"], 100.25)
        csv_payload = SPEEDTEST.base64.b64decode(SPEEDTEST.csv_export()).decode("utf-8")
        self.assertIn("timestamp,provider,target", csv_payload)
        self.assertIn("Edge", csv_payload)

    def test_csv_export_neutralizes_formulas_without_changing_history(self):
        result = {
            "timestamp": "2026-11-30T12:00:00+00:00",
            "provider": "cloudflare",
            "target": "=HYPERLINK(\"https://evil.invalid\")",
            "downloadMbps": 1,
            "uploadMbps": 2,
            "latencyMs": 3,
            "jitterMs": 4,
            "clientIp": "+1-2",
            "warnings": [],
        }
        SPEEDTEST.append_result(result)
        stored = SPEEDTEST.read_results(10)[0]
        self.assertEqual(stored["target"], result["target"])
        self.assertEqual(stored["clientIp"], "+1-2")
        exported = SPEEDTEST.base64.b64decode(SPEEDTEST.csv_export()).decode("utf-8")
        rows = list(csv.DictReader(io.StringIO(exported)))
        self.assertEqual(rows[0]["target"], "'=HYPERLINK(\"https://evil.invalid\")")
        self.assertEqual(rows[0]["clientIp"], "'+1-2")

    def test_atomic_json_writes_use_unique_files_under_concurrency(self):
        barrier = threading.Barrier(8)

        def write(index):
            barrier.wait()
            SPEEDTEST.write_json_atomic(
                str(RUNTIME / "concurrent.json"), {"writer": index}
            )

        threads = [threading.Thread(target=write, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        payload = SPEEDTEST.read_json(str(RUNTIME / "concurrent.json"), {})
        self.assertIn(payload.get("writer"), range(8))
        self.assertEqual(list(RUNTIME.glob("concurrent.json.*.new")), [])

    def test_upload_payload_grows_past_one_mebibyte_with_a_safety_bound(self):
        size = 1024 * 1024
        for _ in range(3):
            size = SPEEDTEST.adaptive_upload_size(size, 0.1)
        self.assertGreater(size, 1024 * 1024)
        self.assertLessEqual(size, SPEEDTEST.MAX_UPLOAD_PAYLOAD_BYTES)
        self.assertLessEqual(SPEEDTEST.MAX_UPLOAD_PAYLOAD_BYTES, 32 * 1024 * 1024)

    def test_measurement_deadline_kills_blocked_worker(self):
        def block_forever(*_args, **_kwargs):
            while True:
                time.sleep(1)

        started = time.monotonic()
        with mock.patch.object(SPEEDTEST, "measure", side_effect=block_forever), mock.patch.object(
            SPEEDTEST, "MAX_MEASUREMENT_SECONDS", 0.1
        ):
            with self.assertRaisesRegex(SPEEDTEST.SpeedtestError, "runtime limit"):
                SPEEDTEST.run_measurement_locked(
                    SPEEDTEST.load_settings(str(RUNTIME / "missing.xml")),
                    "cloudflare",
                    "auto",
                    "deadline-test",
                )
        self.assertLess(time.monotonic() - started, 3)
        progress = SPEEDTEST.read_json(SPEEDTEST.PROGRESS_FILE, {})
        self.assertEqual(progress["runId"], "deadline-test")
        self.assertEqual(progress["state"], "failed")

    def test_run_request_is_base64_validated(self):
        request = SPEEDTEST.base64.b64encode(
            json.dumps(
                {
                    "provider": "cloudflare",
                    "target": "public-edge",
                    "runId": "test-run",
                }
            ).encode()
        ).decode()
        self.assertEqual(
            SPEEDTEST.decode_request(request),
            ("cloudflare", "public-edge", "test-run"),
        )
        invalid = SPEEDTEST.base64.b64encode(
            json.dumps({"provider": "ookla", "target": "1"}).encode()
        ).decode()
        with self.assertRaises(SPEEDTEST.SpeedtestError):
            SPEEDTEST.decode_request(invalid)

    def test_history_is_a_normalized_csv(self):
        SPEEDTEST.ensure_history()
        with open(SPEEDTEST.HISTORY_FILE, newline="", encoding="utf-8") as stream:
            reader = csv.reader(stream)
            self.assertEqual(next(reader), list(SPEEDTEST.HISTORY_FIELDS))

    def test_history_initialization_is_safe_for_concurrent_readers(self):
        barrier = threading.Barrier(8)

        def initialize():
            barrier.wait()
            SPEEDTEST.ensure_history()

        threads = [threading.Thread(target=initialize) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        with open(SPEEDTEST.HISTORY_FILE, newline="", encoding="utf-8") as stream:
            self.assertEqual(list(csv.reader(stream)), [list(SPEEDTEST.HISTORY_FIELDS)])

    def test_syslog_values_remove_controls_and_bound_length(self):
        value = SPEEDTEST.syslog_text("target\r\nname\x1b[31m" + "x" * 200, 24)
        self.assertEqual(len(value), 24)
        self.assertNotRegex(value, r"[\r\n\x1b\x00-\x1f\x7f]")


if __name__ == "__main__":
    unittest.main()
