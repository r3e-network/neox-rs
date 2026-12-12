"""Tests for the mixed-client Neo X DKG epoch gate."""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import sys
import threading
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


SCRIPT = pathlib.Path(__file__).parents[1] / "neox-mixed-dkg-e2e.py"
SPEC = importlib.util.spec_from_file_location("neox_mixed_dkg_e2e", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
GATE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GATE
SPEC.loader.exec_module(GATE)


def encode_uint256(value: int) -> str:
    return f"0x{value:064x}"


def encode_bytes(value: bytes) -> str:
    padding = bytes((-len(value)) % 32)
    return "0x" + (32).to_bytes(32, "big").hex() + len(value).to_bytes(32, "big").hex() + (
        value + padding
    ).hex()


def block(height: int) -> dict:
    return {
        "hash": encode_uint256(height),
        "parentHash": encode_uint256(height - 1),
        "stateRoot": "0x" + "33" * 32,
        "transactionsRoot": "0x" + "44" * 32,
        "receiptsRoot": "0x" + "55" * 32,
        "number": hex(height),
    }


class FakeNeoXRpc(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - standard-library callback name
        length = int(self.headers["content-length"])
        request = json.loads(self.rfile.read(length))
        method = request["method"]
        if method == "eth_chainId":
            result = "0x1234"
        elif method == "eth_blockNumber":
            self.server.polls += 1
            result = hex((5 if self.server.polls == 1 else 8) + self.server.skew)
        elif method == "net_peerCount":
            result = "0x1"
        elif method == "eth_getBlockByNumber":
            height = int(request["params"][0], 16)
            self.server.heights.append(height)
            result = block(height)
        elif method == "eth_call":
            data = request["params"][0]["data"]
            selector = request["params"][1]
            self.server.selectors.append(selector)
            if not isinstance(selector, dict) or selector.get("requireCanonical") is not True:
                self.send_error(400, "expected a canonical block hash")
                return
            if data == GATE.ROUND_NUMBER_CALL:
                height = int(selector["blockHash"], 16)
                result = encode_uint256((1 if height < 8 else 2) + self.server.round_delta)
            elif data.startswith(GATE.AGGREGATED_COMMITMENTS_CALL):
                result = encode_bytes(bytes([0x66]) * GATE.AGGREGATED_COMMITMENT_BYTES)
            else:
                self.send_error(400, "unsupported contract call")
                return
        else:
            self.send_error(400, f"unsupported method {method}")
            return
        response = json.dumps(
            {"jsonrpc": "2.0", "id": request["id"], "result": result}
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class MixedDkgGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.other = self.start_server(), self.start_server()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.other_url = f"http://127.0.0.1:{self.other.server_port}"

    def start_server(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeNeoXRpc)
        server.heights = []
        server.selectors = []
        server.skew = server.round_delta = server.polls = 0
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def test_decodes_strict_abi_values(self) -> None:
        self.assertEqual(GATE.decode_abi_uint256(encode_uint256(7), "round"), 7)
        payload = bytes(range(128))
        self.assertEqual(GATE.decode_abi_bytes(encode_bytes(payload), "commitment"), payload)
        with self.assertRaises(GATE.GateFailure):
            GATE.decode_abi_bytes("0x", "commitment")
        with self.assertRaisesRegex(GATE.GateFailure, "padding"):
            GATE.decode_abi_bytes(encode_bytes(b"x")[:-2] + "01", "commitment")
        for value in ("0x01", "0x 1", "0x1_0", "0x", None):
            with self.subTest(value=value), self.assertRaises(GATE.GateFailure):
                GATE.decode_quantity(value, "height")

    def test_time_bounds_must_be_finite(self) -> None:
        for name in ("gate_timeout", "rpc_timeout", "poll_interval", "min_prover_average_seconds"):
            args = self.epoch_args()
            args.reth_metrics = self.url
            setattr(args, name, float("nan"))
            with self.subTest(name=name), self.assertRaisesRegex(GATE.GateFailure, "finite"):
                GATE.validate_args(args)

    def test_reads_prometheus_counter_with_labels(self) -> None:
        payload = """
        # HELP reth_neox_dkg_replacements_total replacements
        reth_neox_dkg_replacements_total{client=\"reth\"} 3
        """
        original_urlopen = GATE.urllib.request.urlopen

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self):
                return payload.encode()

        try:
            GATE.urllib.request.urlopen = lambda *_args, **_kwargs: Response()
            self.assertEqual(
                GATE.read_prometheus_counter(
                    "http://metrics", GATE.DKG_REPLACEMENTS_METRIC, 1.0
                ),
                3.0,
            )
        finally:
            GATE.urllib.request.urlopen = original_urlopen

    def test_requires_metrics_for_replacement_gate(self) -> None:
        args = argparse.Namespace(
            geth=[self.url],
            expected_geth=1,
            minimum_blocks=0,
            gate_timeout=1.0,
            poll_interval=0.01,
            rpc_timeout=1.0,
            minimum_peers=1,
            max_height_skew=0,
            max_transient_errors=0,
            require_replacements=True,
            require_view_change=False,
            require_prover_attempts=False,
            min_prover_average_seconds=None,
            reth_metrics=None,
        )
        with self.assertRaisesRegex(GATE.GateFailure, "--reth-metrics"):
            GATE.validate_args(args)

    def epoch_args(self):
        return argparse.Namespace(
            reth=self.url,
            geth=[self.other_url],
            expected_geth=1,
            minimum_blocks=0,
            gate_timeout=3.0,
            poll_interval=0.01,
            rpc_timeout=1.0,
            minimum_peers=1,
            max_height_skew=0,
            max_transient_errors=0,
            no_round_advance=False,
            allow_reorgs=False,
            require_reorg=False,
            require_transient_recovery=False,
            require_replacements=False,
            require_view_change=False,
            require_prover_attempts=False,
            min_prover_average_seconds=None,
            reth_metrics=None,
        )

    def test_runs_two_client_epoch_and_commitment_gate(self) -> None:
        args = self.epoch_args()
        self.other.skew = args.max_height_skew = 3
        report = GATE.run_gate(args)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["clients"], 2)
        self.assertEqual(report["initial_round"], 1)
        self.assertEqual(report["final_round"], 2)
        self.assertEqual(report["blocks_checked"], 4)
        self.assertEqual(report["initial_common_block_hash"], encode_uint256(5))
        self.assertEqual(report["latest_common_block_hash"], encode_uint256(8))
        for server in (self.server, self.other):
            self.assertEqual(server.heights, [5, 6, 7, 8])
            self.assertEqual(server.selectors, [
                {"blockHash": encode_uint256(h), "requireCanonical": True}
                for h in (5, 5, 8, 8)
            ])
        self.assertIsNotNone(report["initial_aggregate_commitment_sha256"])
        self.assertIsNotNone(report["aggregate_commitment_sha256"])

    def test_rejects_starting_round_commitment_divergence(self) -> None:
        original_parallel_map = GATE.parallel_map
        try:
            def divergent_map(clients, operation):
                if operation.__name__ == "<lambda>":
                    values = {}
                    for index, client in enumerate(clients):
                        values[client.name] = bytes([0x66 + index]) * GATE.AGGREGATED_COMMITMENT_BYTES
                    return values
                return original_parallel_map(clients, operation)

            GATE.parallel_map = divergent_map
            clients = [
                GATE.RpcClient("reth", self.url, 1.0),
                GATE.RpcClient("geth-1", self.url, 1.0),
            ]
            with self.assertRaisesRegex(GATE.GateFailure, "aggregate commitment differs"):
                GATE.verify_aggregate_commitment(clients, 1, encode_uint256(5))
        finally:
            GATE.parallel_map = original_parallel_map

    def test_rejects_cross_client_chain_divergence(self) -> None:
        snapshots = {
            "reth": GATE.NodeSnapshot("reth", 1, 10, 1),
            "geth-1": GATE.NodeSnapshot("geth-1", 2, 10, 1),
        }
        with self.assertRaisesRegex(GATE.GateFailure, "chain ID"):
            GATE.validate_snapshots(snapshots, 1, 1, 0)

    def test_rejects_duplicate_validator_url(self) -> None:
        args = self.epoch_args()
        args.geth = [self.url + "/"]
        with self.assertRaisesRegex(GATE.GateFailure, "distinct"):
            GATE.run_gate(args)

    def test_rejects_round_disagreement_at_the_same_block(self) -> None:
        self.other.round_delta = 1
        with self.assertRaisesRegex(GATE.GateFailure, "DKG round diverges"):
            GATE.run_gate(self.epoch_args())

    def test_same_block_cannot_advance_round_between_polls(self) -> None:
        args = self.epoch_args()
        args.allow_reorgs = True
        with patch.object(GATE, "validate_snapshots", return_value=5), patch.object(
            GATE, "verify_round", side_effect=[1, 2]
        ), self.assertRaisesRegex(GATE.GateFailure, "unchanged block"):
            GATE.run_gate(args)

    def test_round_must_not_regress_along_a_continuous_chain(self) -> None:
        args = self.epoch_args()
        args.allow_reorgs = True
        args.minimum_blocks = 3
        with patch.object(GATE, "validate_snapshots", side_effect=[5, 6, 8]), patch.object(
            GATE, "verify_round", side_effect=[1, 3, 2]
        ), self.assertRaisesRegex(GATE.GateFailure, "round regressed"):
            GATE.run_gate(args)

    def test_transient_mid_range_retry_counts_only_verified_heights(self) -> None:
        args = self.epoch_args()
        args.max_transient_errors = 1
        args.require_transient_recovery = True
        read_block = GATE.read_block
        failed = False

        def interrupt_once(client, height):
            nonlocal failed
            if client.name == "reth" and height == 7 and not failed:
                failed = True
                raise GATE.RpcFailure("interrupted poll")
            return read_block(client, height)

        with patch.object(GATE, "read_block", side_effect=interrupt_once):
            report = GATE.run_gate(args)
        self.assertEqual(report["transient_rpc_errors"], 1)
        self.assertEqual(report["blocks_checked"], 4)
        self.assertEqual(report["latest_common_block_hash"], encode_uint256(8))

    def test_rejects_wrong_height_or_missing_roots_even_if_all_clients_agree(self) -> None:
        for field, value in (("number", "0x4"), ("stateRoot", None), ("receiptsRoot", "0x1")):
            with self.subTest(field=field), patch.object(
                GATE, "read_block", return_value={**block(5), field: value}
            ), self.assertRaisesRegex(GATE.GateFailure, field):
                GATE.run_gate(self.epoch_args())

    def test_rejects_interior_divergence_even_when_reorgs_are_allowed(self) -> None:
        args = self.epoch_args()
        args.allow_reorgs = True

        def disagree(client, height):
            current = block(height)
            if height == 7 and client.name == "geth-1":
                current["transactionsRoot"] = encode_uint256(42)
            return current

        with patch.object(GATE, "read_block", side_effect=disagree):
            with self.assertRaisesRegex(GATE.GateFailure, "transactionsRoot diverges"):
                GATE.run_gate(args)

    def test_reorg_requires_an_agreed_replacement_of_the_anchor(self) -> None:
        clients = [GATE.RpcClient("reth", self.url, 1.0)]
        for height in (5, 6, 8):
            with self.subTest(height=height):
                with self.assertRaisesRegex(GATE.GateFailure, "canonical head continuity"):
                    GATE.verify_chain_progress(clients, height, 5, encode_uint256(99), False)
                head, reorg = GATE.verify_chain_progress(
                    clients, height, 5, encode_uint256(99), True
                )
                self.assertTrue(reorg)
                self.assertEqual(head, encode_uint256(height))

    def test_reorg_mode_cannot_accept_disconnected_headers(self) -> None:
        args = self.epoch_args()
        args.allow_reorgs = True
        for broken_height in (6, 7, 8):
            self.server.polls = self.other.polls = 0

            def broken(_client, height):
                current = block(height)
                if height == broken_height:
                    current["parentHash"] = encode_uint256(99)
                return current

            with self.subTest(height=broken_height), patch.object(
                GATE, "read_block", side_effect=broken
            ), self.assertRaisesRegex(GATE.GateFailure, "canonical head continuity"):
                GATE.run_gate(args)


if __name__ == "__main__":
    unittest.main()
