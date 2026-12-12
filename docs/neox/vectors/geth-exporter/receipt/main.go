// Run inside the pinned Neo X Geth module with the signing vectors as the argument.
// The five transactions are trie inputs only. They share a nonce and do not form an executable block.
package main

import (
	"bytes"
	"encoding/json"
	"os"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/trie/trienode"
)

type vector struct {
	Root  common.Hash   `json:"root"`
	Paths []common.Hash `json:"paths"`
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func prove(values types.DerivableList) vector {
	tree := trie.NewEmpty(nil)
	var encoded bytes.Buffer
	for i := 0; i < values.Len(); i++ {
		encoded.Reset()
		values.EncodeIndex(i, &encoded)
		check(tree.Update(rlp.AppendUint64(nil, uint64(i)), bytes.Clone(encoded.Bytes())))
	}
	out := vector{Root: tree.Hash()}
	if out.Root != types.DeriveSha(values, trie.NewStackTrie(nil)) {
		panic("ordered trie root mismatch")
	}
	for i := 0; i < values.Len(); i++ {
		key := rlp.AppendUint64(nil, uint64(i))
		var nodes trienode.ProofList
		check(tree.Prove(key, &nodes))
		value, err := trie.VerifyProof(out.Root, key, nodes.Set())
		check(err)
		encoded.Reset()
		values.EncodeIndex(i, &encoded)
		if !bytes.Equal(value, encoded.Bytes()) {
			panic("proof value mismatch")
		}
		// Each node is already a complete RLP item. Preserve root-to-leaf order.
		raw, err := rlp.EncodeToBytes(nodes)
		check(err)
		out.Paths = append(out.Paths, crypto.Keccak256Hash(raw))
	}
	return out
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	check(err)
	var samples []struct {
		Raw hexutil.Bytes `json:"raw"`
	}
	check(json.Unmarshal(data, &samples))
	var transactions types.Transactions
	var receipts types.Receipts
	for i, sample := range samples[:5] {
		tx := new(types.Transaction)
		check(tx.UnmarshalBinary(sample.Raw))
		if tx.Type() != uint8(i) || tx.ChainId().Uint64() != 47763 {
			panic("unexpected signing sample")
		}
		transactions = append(transactions, tx)
		receipts = append(receipts, &types.Receipt{
			Type: tx.Type(), Status: uint64(i % 2), CumulativeGasUsed: uint64(i+1) * 21000,
		})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	check(enc.Encode(map[string]vector{"transactions": prove(transactions), "receipts": prove(receipts)}))
}
