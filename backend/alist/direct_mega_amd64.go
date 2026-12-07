//go:build amd64 && !purego

package alist

import (
	"crypto/cipher"

	"golang.org/x/sys/cpu"
)

var megaHasAESNI = cpu.X86.HasAES

//go:noescape
func megaChunkMACBlocksAsm(rk *[176]byte, mac *[16]byte, data *byte, blocks int)

func megaChunkMACBlocks(block cipher.Block, rk *[176]byte, mac [16]byte, fullPlain []byte) [16]byte {
	if megaHasAESNI && rk != nil && len(fullPlain) >= 16 {
		megaChunkMACBlocksAsm(rk, &mac, &fullPlain[0], len(fullPlain)/16)
		return mac
	}
	return megaChunkMACBlocksGeneric(block, mac, fullPlain)
}
