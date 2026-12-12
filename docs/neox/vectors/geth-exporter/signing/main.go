// Run with go run from the pinned Neo X Geth checkout. No RPC or wallet is used.
package main

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

type sample struct {
	Sender common.Address `json:"sender"`
	Digest common.Hash    `json:"digest"`
	Raw    hexutil.Bytes  `json:"raw"`
}

func main() {
	// Public fixture keys. Never use these accounts for funds.
	key, err := crypto.ToECDSA(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		panic(err)
	}
	authority, err := crypto.ToECDSA(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		panic(err)
	}
	to := common.HexToAddress("0x42")
	list := types.AccessList{{Address: to, StorageKeys: []common.Hash{{31: 7}}}}
	var samples []sample
	for _, id := range []uint64{47763, 12227332} {
		chain := new(big.Int).SetUint64(id)
		signer := types.LatestSignerForChainID(chain)
		auth, err := types.SignSetCode(authority, types.SetCodeAuthorization{
			ChainID: *uint256.NewInt(id), Address: to, Nonce: 4,
		})
		if err != nil {
			panic(err)
		}
		for _, body := range []types.TxData{
			&types.LegacyTx{Nonce: 7, GasPrice: big.NewInt(20), Gas: 21000, To: &to, Value: big.NewInt(9)},
			&types.AccessListTx{ChainID: chain, Nonce: 7, GasPrice: big.NewInt(20), Gas: 90000, To: &to, Value: big.NewInt(9), AccessList: list},
			&types.DynamicFeeTx{ChainID: chain, Nonce: 7, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(20), Gas: 90000, Data: []byte{0x60, 0x00}},
			&types.BlobTx{ChainID: uint256.NewInt(id), Nonce: 7, GasTipCap: uint256.NewInt(1), GasFeeCap: uint256.NewInt(20), Gas: 90000, To: to, Value: uint256.NewInt(9), BlobFeeCap: uint256.NewInt(2), BlobHashes: []common.Hash{{0: 1, 31: 42}}},
			&types.SetCodeTx{ChainID: uint256.NewInt(id), Nonce: 7, GasTipCap: uint256.NewInt(1), GasFeeCap: uint256.NewInt(20), Gas: 90000, To: to, Value: uint256.NewInt(9), AuthList: []types.SetCodeAuthorization{auth}},
		} {
			tx := types.NewTx(body)
			signed, err := types.SignTx(tx, signer, key)
			if err != nil {
				panic(err)
			}
			raw, err := signed.MarshalBinary()
			if err != nil {
				panic(err)
			}
			samples = append(samples, sample{crypto.PubkeyToAddress(key.PublicKey), signer.Hash(tx), raw})
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(samples); err != nil {
		panic(err)
	}
}
