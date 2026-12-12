// Run this file with go test from the pinned Neo X Geth checkout.
// The Rust CLI and the Go peer communicate only through a loopback TCP socket.
package light_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
)

type chain struct {
	config  *params.ChainConfig
	genesis *types.Block
	headers []*types.Header
}

func (c *chain) Config() *params.ChainConfig  { return c.config }
func (c *chain) Genesis() *types.Block        { return c.genesis }
func (c *chain) CurrentHeader() *types.Header { return c.headers[len(c.headers)-1] }

func (c *chain) serve(p *p2p.Peer, rw p2p.MsgReadWriter, restore bool) error {
	peer := eth.NewPeer(eth.ETH69, p, rw, nil, nil, c.config)
	defer peer.Close()
	tip := c.CurrentHeader()
	head := eth.BlockRangeUpdatePacket{LatestBlock: tip.Number.Uint64(), LatestBlockHash: tip.Hash()}
	if err := peer.Handshake(c.config.ChainID.Uint64(), c, head); err != nil {
		return err
	}
	if restore {
		return reply(peer, rw, eth.HashOrNumber{Hash: tip.Hash()}, []*types.Header{tip})
	}
	headers := c.headers
	if headers[0].Number.Uint64() != 1 {
		if err := reply(peer, rw, eth.HashOrNumber{Hash: headers[0].Hash()}, headers[:1]); err != nil {
			return err
		}
		headers = headers[1:]
	}
	return reply(peer, rw, eth.HashOrNumber{Number: headers[0].Number.Uint64()}, headers)
}

func reply(peer *eth.Peer, rw p2p.MsgReadWriter, origin eth.HashOrNumber, headers []*types.Header) error {
	msg, err := rw.ReadMsg()
	if err != nil {
		return err
	}
	defer msg.Discard()
	if msg.Code != eth.GetBlockHeadersMsg {
		return fmt.Errorf("unexpected message %d", msg.Code)
	}
	var req eth.GetBlockHeadersPacket
	if err := msg.Decode(&req); err != nil {
		return err
	}
	if req.Origin != origin || req.Amount != uint64(len(headers)) || req.Skip != 0 || req.Reverse {
		return fmt.Errorf("unexpected header request %+v", req.GetBlockHeadersRequest)
	}
	raw := make([]rlp.RawValue, len(headers))
	for i, h := range headers {
		if raw[i], err = rlp.EncodeToBytes(h); err != nil {
			return err
		}
	}
	return peer.ReplyBlockHeadersRLP(req.RequestId, raw)
}

// Use only historical ranges with both hashes pinned in the SDK's regression vectors.
func forkWindow(t *testing.T, root, name, url string, activation uint64) []*types.Header {
	t.Helper()
	var windows map[string][]struct {
		Start, End   uint64
		Anchor, Hash string
	}
	readJSON(t, filepath.Join(root, "crates/neox/sdk/tests/fixtures/history.json"), &windows)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	client, err := ethclient.DialContext(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, w := range windows[name] {
		if w.Start >= activation || w.End < activation || w.End-w.Start != 16 {
			continue
		}
		var headers []*types.Header
		for n := w.Start; n <= w.End; n++ {
			h, err := client.HeaderByNumber(ctx, new(big.Int).SetUint64(n))
			if err != nil {
				t.Fatal(err)
			}
			if h.Number.Uint64() != n || (len(headers) > 0 && h.ParentHash != headers[len(headers)-1].Hash()) {
				t.Fatalf("invalid RPC chain at %d", n)
			}
			headers = append(headers, h)
		}
		if headers[0].Hash().Hex() != w.Anchor || headers[16].Hash().Hex() != w.Hash {
			t.Fatal("unexpected fork window")
		}
		return headers
	}
	t.Fatal("missing fork window")
	return nil
}

func readJSON(t *testing.T, path string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatal(err)
	}
}

func TestNeoXLight(t *testing.T) {
	root, oracle, bin := os.Getenv("NEOX_RS_ROOT"), os.Getenv("NEOX_GETH_ROOT"), os.Getenv("NEOX_LIGHT_BIN")
	if root == "" || oracle == "" || bin == "" {
		t.Fatal("set NEOX_RS_ROOT, NEOX_GETH_ROOT and NEOX_LIGHT_BIN")
	}
	for _, network := range []struct{ name, genesis string }{{"mainnet", "mainnet"}, {"t4", "testnet"}} {
		t.Run(network.name, func(t *testing.T) {
			var genesis core.Genesis
			var header types.Header
			readJSON(t, filepath.Join(oracle, "config", "genesis_"+network.genesis+".json"), &genesis)
			readJSON(t, filepath.Join(root, "crates/neox/sdk/tests/fixtures", network.name+"-1.json"), &header)
			c := &chain{genesis.Config, genesis.ToBlock(), []*types.Header{&header}}
			if header.ParentHash != c.genesis.Hash() {
				t.Fatal("genesis mismatch")
			}

			runPair(t, c, bin, network.name)
			if url := os.Getenv("NEOX_" + strings.ToUpper(network.name) + "_RPC"); url != "" {
				t.Run("prepare-extension", func(t *testing.T) {
					c.headers = forkWindow(t, root, network.name, url, c.config.NeoXPrepareRequestExtensionBlock.Uint64())
					runPair(t, c, bin, network.name)
				})
			}
		})
	}
}

func runPair(t *testing.T, c *chain, bin, name string) {
	data := t.TempDir()
	for _, restore := range []bool{false, true} {
		t.Run(fmt.Sprintf("restore=%t", restore), func(t *testing.T) {
			key, err := crypto.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			protocol := p2p.Protocol{Name: eth.ProtocolName, Version: eth.ETH69, Length: 18,
				Run: func(p *p2p.Peer, rw p2p.MsgReadWriter) error {
					err := c.serve(p, rw, restore)
					served <- err
					if err == nil {
						_, err = rw.ReadMsg()
					}
					return err
				},
			}
			server := p2p.Server{Config: p2p.Config{
				PrivateKey: key, MaxPeers: 1, NoDiscovery: true, NoDial: true,
				Name: "neox-light-test", ListenAddr: "127.0.0.1:0", Protocols: []p2p.Protocol{protocol},
			}}
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}
			defer server.Stop()
			addr, err := net.ResolveTCPAddr("tcp", server.ListenAddr)
			if err != nil {
				t.Fatal(err)
			}
			node := enode.NewV4(&key.PublicKey, addr.IP, addr.Port, addr.Port)
			header := c.CurrentHeader()
			args := []string{"--chain", name, "--peer", node.URLv4(), "--to", header.Number.String(), "--data-dir", data}
			if !restore && len(c.headers) > 1 {
				anchor := c.headers[0]
				args = append(args, "--anchor-height", anchor.Number.String(), "--anchor-hash", anchor.Hash().Hex())
			}
			cmd := exec.Command(bin, args...)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("CLI failed: %v %s", err, output)
			}
			select {
			case err := <-served:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no header served")
			}
			if !bytes.Contains(output, []byte("height="+header.Number.String()+" hash="+header.Hash().Hex()+" state_root="+header.Root.Hex())) {
				t.Fatalf("unexpected checkpoint %s", output)
			}
		})
	}
}
