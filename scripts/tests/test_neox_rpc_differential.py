"""Unit tests for the Neo X RPC differential helpers."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).parents[1] / "neox-rpc-differential.py"
SPEC = importlib.util.spec_from_file_location("neox_rpc_differential", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
DIFF = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = DIFF
SPEC.loader.exec_module(DIFF)


class RpcDifferentialTests(unittest.TestCase):
    def test_bounds_block_transaction_hashes(self) -> None:
        hashes = [f"0x{i:064x}" for i in range(3)]
        self.assertEqual(DIFF.block_transaction_hashes({"transactions": hashes}, 2), hashes[:2])

    def test_rejects_duplicate_or_malformed_transaction_hashes(self) -> None:
        tx_hash = "0x" + "11" * 32
        for hashes in ([tx_hash, tx_hash], ["0x1"], [None]):
            with self.subTest(hashes=hashes), self.assertRaises(DIFF.RpcFailure):
                DIFF.block_transaction_hashes({"transactions": hashes}, 2)

    def test_rejects_unavailable_or_misplaced_execution_results(self) -> None:
        tx_hash = "0x" + "12" * 32
        block = {"number": "0x15", "hash": "0x" + "34" * 32}
        for method, key in (
            ("eth_getTransactionByHash", "hash"),
            ("eth_getTransactionReceipt", "transactionHash"),
        ):
            obj = {
                key: tx_hash,
                "blockHash": block["hash"],
                "blockNumber": block["number"],
                "transactionIndex": "0x2",
            }
            if key == "transactionHash":
                obj["status"] = "0x1"
            client = mock.Mock()
            client.call.return_value = obj
            self.assertEqual(DIFF.read_execution_object(client, method, tx_hash, block, 2), obj)
            for result in (None, {}, *({**obj, field: None} for field in obj), {**obj, "transactionIndex": "0x1"}):
                client.call.return_value = result
                with self.subTest(method=method, result=result), self.assertRaises(DIFF.RpcFailure):
                    DIFF.read_execution_object(client, method, tx_hash, block, 2)

    def test_rejects_wrong_block_number_and_missing_roots(self) -> None:
        header = _FakeClient(4).call("eth_getBlockByNumber", ["0x4", False])
        for field in ("number", "hash", "stateRoot", "transactionsRoot", "receiptsRoot"):
            with self.subTest(field=field), self.assertRaises(DIFF.RpcFailure):
                DIFF.validate_block({**header, field: "0x1"}, 4, "local")

    def test_rejects_null_and_mismatched_rpc_responses(self) -> None:
        client = DIFF.RpcClient("http://localhost", 1)
        with mock.patch.object(DIFF.urllib.request, "urlopen"), mock.patch.object(
            DIFF.json, "load"
        ) as load:
            for body in ({"id": 1, "result": None}, {"id": 1, "result": "0x1"}, []):
                load.return_value = body
                with self.subTest(body=body), self.assertRaises(DIFF.RpcFailure):
                    client.call("eth_blockNumber")

    def test_rejects_full_transaction_objects(self) -> None:
        with self.assertRaisesRegex(DIFF.RpcFailure, "requires.*hashes"):
            DIFF.block_transaction_hashes({"transactions": [{"hash": "0x1"}]}, 1)

    def test_compares_only_known_rpc_fields(self) -> None:
        mismatches = []
        DIFF.compare_rpc_object(
            mismatches,
            "transaction",
            "0x1",
            {"hash": "0x1", "unknown": "local"},
            {"hash": "0x1", "unknown": "reference"},
            ["hash"],
        )
        self.assertEqual(mismatches, [])


class _FakeClient:
    """Records calls and answers deterministically for the differential main loop."""

    def __init__(self, head: int) -> None:
        self.head = head
        self.calls: list[str] = []

    def call(self, method: str, params: object = None) -> object:
        self.calls.append(method)
        if method == "eth_blockNumber":
            return hex(self.head)
        if method == "eth_chainId":
            return "0xba93"
        if method == "eth_getBlockByNumber":
            return {**dict.fromkeys(DIFF.BLOCK_FIELDS, "0x" + "12" * 32), "number": params[0]}
        if method in ("eth_gasPrice", "eth_envelopeFee", "eth_maxEnvelopeGas"):
            # Head-dependent; only reached when both endpoints share the head.
            return "0x1"
        if method == "eth_getStorageAt":
            return "0x0"
        if method == "eth_getCode":
            return "0xabcd"
        raise AssertionError(f"unexpected method {method}")


def _run_main(local_head: int, reference_head: int) -> tuple[dict, _FakeClient, _FakeClient, int]:
    local = _FakeClient(local_head)
    reference = _FakeClient(reference_head)
    clients = {"local": local, "reference": reference}
    argv = [
        "neox-rpc-differential.py",
        "--local",
        "local",
        "--reference",
        "reference",
        "--max-height-skew",
        "1000000",
    ]
    buffer = io.StringIO()
    with mock.patch.object(DIFF, "RpcClient", side_effect=lambda url, _timeout: clients[url]):
        with mock.patch.object(sys, "argv", argv):
            with contextlib.redirect_stdout(buffer):
                exit_code = DIFF.main()
    return json.loads(buffer.getvalue()), local, reference, exit_code


class RpcDifferentialGatingTests(unittest.TestCase):
    def test_skips_head_only_policy_rpc_across_a_height_skew(self) -> None:
        report, local, reference, exit_code = _run_main(100, 105)
        # No spurious mismatch, and the head-only methods are recorded as skipped, not called.
        self.assertEqual(report["mismatches"], [])
        self.assertEqual(exit_code, 0)
        self.assertEqual(len(report["skipped"]), 1)
        self.assertEqual(report["skipped"][0]["category"], "policy_rpc")
        self.assertNotIn("eth_gasPrice", local.calls)
        self.assertNotIn("eth_gasPrice", reference.calls)

    def test_compares_head_only_policy_rpc_at_shared_head(self) -> None:
        report, local, _reference, exit_code = _run_main(100, 100)
        # At a shared head the head-only methods are compared, not skipped.
        self.assertEqual(report["mismatches"], [])
        self.assertEqual(exit_code, 0)
        self.assertEqual(report["skipped"], [])
        self.assertIn("eth_gasPrice", local.calls)


if __name__ == "__main__":
    unittest.main()
