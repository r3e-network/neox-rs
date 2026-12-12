// Copy into eth/protocols/beacon at the Neo X Geth commit in source-baseline.toml.
// Run go test ./eth/protocols/beacon -run '^TestNeoXCachedBlobsVector$' -v.
package beacon

import (
	"crypto/sha256"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	"github.com/ethereum/go-ethereum/rlp"
)

// TestNeoXCachedBlobsVector emits the packet digests used by the Rust beacon/3 tests.
func TestNeoXCachedBlobsVector(t *testing.T) {
	req := GetCachedBlobsPacket{RequestId: 0x1234}
	reply := CachedBlobsPacket{RequestId: req.RequestId}
	for i := range 2 {
		blob := kzg4844.Blob{byte(i), byte(i + 1)}
		commitment, err := kzg4844.BlobToCommitment(&blob)
		if err != nil {
			t.Fatal(err)
		}
		proofs, err := kzg4844.ComputeCellProofs(&blob)
		if err != nil {
			t.Fatal(err)
		}
		hash := common.Hash(kzg4844.CalcBlobHashV1(sha256.New(), &commitment))
		req.GetCachedBlobsRequest = append(req.GetCachedBlobsRequest, hash)
		reply.Commitments = append(reply.Commitments, commitment[:])
		reply.Blobs = append(reply.Blobs, blob[:])
		for _, proof := range proofs {
			reply.Proofs = append(reply.Proofs, proof[:])
		}
	}
	for _, packet := range []any{req, reply} {
		encoded, err := rlp.EncodeToBytes(packet)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%T %d %x", packet, len(encoded), crypto.Keccak256(encoded))
	}
}
