// Copy into consensus/dbft at the Neo X Geth commit in source-baseline.toml.
// Run go test ./consensus/dbft -run '^TestNeoXProposalVectors$' -v.
package dbft

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/holiman/uint256"
)

// TestNeoXProposalVectors signs a wire fixture with the first Rust test validator.
func TestNeoXProposalVectors(t *testing.T) {
	key, err := crypto.ToECDSA(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []struct{ chain, fork uint64 }{{47763, 8530000}, {12227332, 11388000}} {
		tx := types.NewTx(&types.BlobTx{
			ChainID: uint256.NewInt(network.chain), Nonce: 3, Gas: 21000,
			GasTipCap: uint256.NewInt(1), GasFeeCap: uint256.NewInt(2),
			Value: uint256.NewInt(0), BlobFeeCap: uint256.NewInt(3),
			BlobHashes: []common.Hash{common.BytesToHash(bytes.Repeat([]byte{1}, 32))},
			V:          uint256.NewInt(1), R: uint256.NewInt(1), S: uint256.NewInt(2),
		})
		for _, height := range []uint64{network.fork - 1, network.fork} {
			request := &prepareRequest{
				extended: height >= network.fork, Txs: []*types.Transaction{tx}, TxHashes: []common.Hash{tx.Hash()},
				SealingProposal: &types.Header{
					UncleHash: types.EmptyUncleHash, Root: types.EmptyRootHash, ReceiptHash: types.EmptyReceiptsHash,
					TxHash:     types.DeriveSha(types.Transactions{tx}, trie.NewStackTrie(nil)),
					Difficulty: big.NewInt(2), Number: new(big.Int).SetUint64(height),
				},
			}
			payload := &Payload{message: message{Type: prepareRequestType, BlockIndex: height, ViewNumber: byte(height % 7), msgPayload: request}}
			payload.Sender = crypto.PubkeyToAddress(key.PublicKey)
			hash := payload.Hash()
			payload.Witness, err = crypto.Sign(hash.Bytes(), key)
			if err != nil {
				t.Fatal(err)
			}
			if err := payload.Message.Verify(); err != nil {
				t.Fatal(err)
			}
			recovery := &recoveryMessage{}
			recovery.AddPayload(payload)
			encoded, err := rlp.EncodeToBytes(recovery)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%d %x %x", height, hash[:], crypto.Keccak256(encoded))
		}
	}
}
