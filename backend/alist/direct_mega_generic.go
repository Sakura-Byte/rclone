//go:build !amd64 || purego

package alist

import "crypto/cipher"

func megaChunkMACBlocks(block cipher.Block, _ *[176]byte, mac [16]byte, fullPlain []byte) [16]byte {
	return megaChunkMACBlocksGeneric(block, mac, fullPlain)
}
