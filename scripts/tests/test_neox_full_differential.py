"""Unit tests for the all-height Neo X RPC differential gate."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).parents[1] / "neox-full-differential.py"
SPEC = importlib.util.spec_from_file_location("neox_full_differential", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
FULL = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = FULL
SPEC.loader.exec_module(FULL)


class _FakeClient:
    def __init__(self, _url: str, _timeout: float) -> None:
        self.calls: list[str] = []

    def call(self, method: str, params: list[object] | None = None) -> object:
        self.calls.append(method)
        if method == "eth_blockNumber":
            return "0x1"
        if method == "eth_chainId":
            return "0x1234"
        if method == "eth_getBlockTransactionCountByNumber":
            return "0x1" if params == ["0x1"] else "0x0"
        if method == "eth_getBlockByNumber":
            height, full = params
            number = int(height, 16)
            block = {
                **dict.fromkeys(FULL.DIFF.BLOCK_FIELDS, "0x" + "12" * 32),
                "number": height,
                "hash": f"0x{number + 1:064x}",
                "parentHash": f"0x{number:064x}",
                "transactions": [],
            }
            if number:
                tx = {
                    "hash": "0x" + "ab" * 32,
                    "blockHash": block["hash"],
                    "blockNumber": height,
                    "transactionIndex": "0x0",
                }
                block["transactions"] = [tx if full else tx["hash"]]
            return block
        if method == "eth_getTransactionReceipt":
            return {
                "transactionHash": params[0],
                "blockHash": f"0x{2:064x}",
                "blockNumber": "0x1",
                "transactionIndex": "0x0",
                "status": "0x0",
            }
        raise AssertionError(f"unexpected RPC method {method}")


class FullDifferentialTests(unittest.TestCase):
    def run_gate(self, *args: str, client=_FakeClient):
        output = io.StringIO()
        argv = [
            "neox-full-differential.py",
            "--local",
            "local",
            "--reference",
            "reference-a",
            "--reference",
            "reference-b",
            "--progress-every",
            "0",
            *args,
        ]
        with mock.patch.object(FULL.DIFF, "RpcClient", client):
            with mock.patch.object(sys, "argv", argv):
                with contextlib.redirect_stdout(output):
                    exit_code = FULL.main()
        return exit_code, json.loads(output.getvalue())

    def test_compares_receipts_only_against_references(self) -> None:
        exit_code, report = self.run_gate()
        self.assertEqual(exit_code, 0)
        self.assertEqual(report["blocks_checked"], 2)
        self.assertEqual(report["transactions_checked"], 1)
        self.assertEqual(report["receipt_comparisons"], 2)
        self.assertEqual(report["receipt_status_counts"], {"0x0": 1})
        self.assertEqual(report["mismatches"], [])

    def test_rejects_empty_implicit_range(self) -> None:
        code, report = self.run_gate("--from-height", "2")
        self.assertEqual(code, 2)
        self.assertIn("no common blocks", report["error"])

    def test_rejects_agreed_but_inconsistent_payloads(self) -> None:
        class InvalidClient(_FakeClient):
            def call(self, method, params=None):
                result = super().call(method, params)
                if method == "eth_getBlockByNumber" and params[0] == "0x1":
                    if fault == "parent":
                        result["parentHash"] = "0x" + "99" * 32
                    elif fault == "full" and params[1]:
                        result["hash"] = "0x" + "98" * 32
                    elif fault == "tx" and params[1]:
                        result["transactions"][0]["hash"] = "0x" + "97" * 32
                if method == "eth_getTransactionReceipt" and fault == "receipt":
                    result["blockNumber"] = "0x0"
                return result

        for fault in ("parent", "full", "tx", "receipt"):
            with self.subTest(fault=fault):
                code, report = self.run_gate(client=InvalidClient)
                self.assertEqual(code, 2)
                self.assertEqual(report["status"], "error")

    def test_keeps_only_bounded_examples(self) -> None:
        errors = FULL.Mismatches()
        for i in range(200):
            FULL.compare(errors, "block", str(i), 1, 2, "other")
        self.assertEqual(errors.total, 200)
        self.assertEqual(len(errors.examples), 64)


if __name__ == "__main__":
    unittest.main()
