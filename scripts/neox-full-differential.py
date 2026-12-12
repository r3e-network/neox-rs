#!/usr/bin/env python3
"""Compare every canonical block, transaction, and receipt across Neo X RPC endpoints."""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import pathlib
import sys
import time
from typing import Any


def load_single_height_differential():
    path = pathlib.Path(__file__).with_name("neox-rpc-differential.py")
    spec = importlib.util.spec_from_file_location("neox_rpc_differential", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DIFF = load_single_height_differential()


class FullDifferentialFailure(RuntimeError):
    """A transport or malformed-RPC response prevented the scan."""


def quantity(value: object, context: str) -> int:
    try:
        return DIFF.quantity(value)
    except DIFF.RpcFailure as error:
        raise FullDifferentialFailure(f"{context}: {error}") from error


class Mismatches:
    """Keep the report bounded even when a long scan finds repeated disagreements."""

    def __init__(self) -> None:
        self.total = 0
        self.examples: list[dict[str, object]] = []

    def append(self, item: dict[str, object]) -> None:
        self.total += 1
        if len(self.examples) < 64:
            self.examples.append(item)


def compare(
    mismatches: Mismatches,
    category: str,
    key: str,
    expected: object,
    actual: object,
    client: str,
) -> None:
    if expected != actual:
        mismatches.append(
            {
                "category": category,
                "key": key,
                "reference": expected,
                "client": client,
                "actual": actual,
            }
        )


def compare_object(
    mismatches: Mismatches,
    category: str,
    identifier: str,
    expected: object,
    actual: object,
    fields: list[str],
    client: str,
) -> None:
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        compare(mismatches, category, identifier, expected, actual, client)
        return
    for field in fields:
        compare(mismatches, category, f"{identifier}.{field}", expected.get(field), actual.get(field), client)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", required=True, help="Rust/neox-rs JSON-RPC endpoint")
    parser.add_argument(
        "--reference",
        action="append",
        required=True,
        help="Geth or other reference endpoint; repeat for every validator",
    )
    parser.add_argument("--from-height", type=int, default=0)
    parser.add_argument(
        "--to-height",
        type=int,
        help="inclusive height; defaults to the minimum head across all endpoints",
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--retries", type=int, default=3)
    parser.add_argument("--progress-every", type=int, default=100)
    args = parser.parse_args()
    if args.from_height < 0:
        parser.error("--from-height cannot be negative")
    if args.to_height is not None and args.to_height < args.from_height:
        parser.error("--to-height must be at least --from-height")
    if args.retries < 0:
        parser.error("--retries cannot be negative")
    if args.progress_every < 0:
        parser.error("--progress-every cannot be negative")

    urls = [args.local, *args.reference]
    if len({url.rstrip("/") for url in urls}) != len(urls):
        parser.error("each RPC endpoint must be distinct")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive and finite")
    labels = ["local", *[f"reference_{index}" for index in range(1, len(args.reference) + 1)]]
    clients = [DIFF.RpcClient(url, args.timeout) for url in urls]

    def call(client_index: int, method: str, params: list[object] | None = None) -> object:
        last: Exception | None = None
        for attempt in range(args.retries + 1):
            try:
                return clients[client_index].call(method, params)
            except Exception as error:  # noqa: BLE001 - normalize all RPC transport failures
                last = error
                if attempt < args.retries:
                    time.sleep(0.15 * (attempt + 1))
        raise FullDifferentialFailure(f"{labels[client_index]} {method}: {last}") from last

    try:
        heads = [quantity(call(index, "eth_blockNumber"), f"{labels[index]} eth_blockNumber") for index in range(len(clients))]
        target = min(heads) if args.to_height is None else args.to_height
        if target < args.from_height:
            raise FullDifferentialFailure("no common blocks in the requested range")
        if any(head < target for head in heads):
            raise FullDifferentialFailure(
                f"requested height {target} is above an endpoint head: {dict(zip(labels, heads))}"
            )

        chain_ids = [call(index, "eth_chainId") for index in range(len(clients))]
        for index, chain_id in enumerate(chain_ids[1:], 1):
            if chain_id != chain_ids[0]:
                raise FullDifferentialFailure(
                    f"chain id mismatch: {labels[0]}={chain_ids[0]!r}, {labels[index]}={chain_id!r}"
                )

        mismatches = Mismatches()
        block_count = 0
        transaction_count = 0
        receipt_comparisons = 0
        status_counts: dict[str, int] = {}
        previous_hashes: list[str | None] = [None] * len(clients)

        for height in range(args.from_height, target + 1):
            tag = hex(height)
            blocks = [
                call(index, "eth_getBlockByNumber", [tag, False]) for index in range(len(clients))
            ]
            hashes = []
            for index, block in enumerate(blocks):
                DIFF.validate_block(block, height, labels[index])
                parent = previous_hashes[index]
                if parent is not None and block["parentHash"] != parent:
                    raise FullDifferentialFailure(f"{labels[index]}: broken parent at {height}")
                previous_hashes[index] = block["hash"]
                tx_hashes = DIFF.block_transaction_hashes(block, sys.maxsize)
                hashes.append(tx_hashes)
                if index:
                    compare_object(
                        mismatches, "block", tag, blocks[0], block, DIFF.BLOCK_FIELDS, labels[index]
                    )
                    compare(
                        mismatches, "transaction_hashes", tag, hashes[0], tx_hashes, labels[index]
                    )
                count = call(index, "eth_getBlockTransactionCountByNumber", [tag])
                compare(
                    mismatches, "transaction_count", tag, hex(len(tx_hashes)), count, labels[index]
                )

            if hashes[0] and all(items == hashes[0] for items in hashes[1:]):
                transactions = []
                for index, block in enumerate(blocks):
                    full = call(index, "eth_getBlockByNumber", [tag, True])
                    DIFF.validate_block(full, height, labels[index])
                    txs = full.get("transactions")
                    if (
                        full["hash"] != block["hash"]
                        or not isinstance(txs, list)
                        or len(txs) != len(hashes[index])
                    ):
                        raise FullDifferentialFailure(f"{labels[index]}: inconsistent full block {height}")
                    transactions.append(txs)

                # Process a single transaction across all endpoints before fetching the next.
                # This keeps only one local receipt alive for the comparison.
                for offset, tx_hash in enumerate(hashes[0]):
                    identifier = f"{height}:{tx_hash}"
                    for index, block in enumerate(blocks):
                        tx = DIFF.validate_execution_object(
                            transactions[index][offset], "eth_getTransactionByHash", tx_hash, block, offset
                        )
                        receipt = DIFF.validate_execution_object(
                            call(index, "eth_getTransactionReceipt", [tx_hash]),
                            "eth_getTransactionReceipt",
                            tx_hash,
                            block,
                            offset,
                        )
                        if index == 0:
                            local_tx, local_receipt = tx, receipt
                            status = receipt["status"]
                            status_counts[status] = status_counts.get(status, 0) + 1
                            transaction_count += 1
                            continue
                        compare_object(
                            mismatches, "transaction", identifier, local_tx, tx,
                            DIFF.TRANSACTION_FIELDS, labels[index],
                        )
                        compare_object(
                            mismatches, "receipt", identifier, local_receipt, receipt,
                            DIFF.RECEIPT_FIELDS, labels[index],
                        )
                        receipt_comparisons += 1

            block_count += 1
            if args.progress_every and block_count % args.progress_every == 0:
                print(
                    json.dumps(
                        {
                            "progress_height": height,
                            "target": target,
                            "blocks_checked": block_count,
                            "transactions_checked": transaction_count,
                            "mismatches": mismatches.total,
                        }
                    ),
                    flush=True,
                )

    except (FullDifferentialFailure, DIFF.RpcFailure) as error:
        print(json.dumps({"status": "error", "error": str(error)}, indent=2))
        return 2

    report: dict[str, Any] = {
        "status": "ok" if not mismatches.total else "mismatch",
        "endpoints": dict(zip(labels, urls)),
        "heads": dict(zip(labels, heads)),
        "chain_id": chain_ids[0],
        "from_height": args.from_height,
        "to_height": target,
        "blocks_checked": block_count,
        "transactions_checked": transaction_count,
        "receipt_comparisons": receipt_comparisons,
        "receipt_status_counts": status_counts,
        "mismatch_count": mismatches.total,
        "mismatches": mismatches.examples,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not mismatches.total else 1


if __name__ == "__main__":
    sys.exit(main())
