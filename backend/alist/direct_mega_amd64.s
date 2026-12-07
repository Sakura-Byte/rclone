//go:build amd64 && !purego

#include "textflag.h"

// func megaChunkMACBlocksAsm(rk *[176]byte, mac *[16]byte, data *byte, blocks int)
//
// Computes AES-128 CBC-MAC over `blocks` full 16-byte blocks in hardware registers
// using AES-NI, keeping all 11 round keys in X0..X10 and running MAC in X11.
// X15 is never touched (Go register ABI zero-register invariant).
TEXT ·megaChunkMACBlocksAsm(SB), NOSPLIT, $0-32
	MOVQ rk+0(FP), AX
	MOVQ mac+8(FP), DX
	MOVQ data+16(FP), SI
	MOVQ blocks+24(FP), CX

	TESTQ CX, CX
	JLE   done

	// Load all 11 AES-128 round keys once.
	MOVUPS 0(AX), X0
	MOVUPS 16(AX), X1
	MOVUPS 32(AX), X2
	MOVUPS 48(AX), X3
	MOVUPS 64(AX), X4
	MOVUPS 80(AX), X5
	MOVUPS 96(AX), X6
	MOVUPS 112(AX), X7
	MOVUPS 128(AX), X8
	MOVUPS 144(AX), X9
	MOVUPS 160(AX), X10

	// Load initial MAC state.
	MOVUPS (DX), X11

loop:
	MOVUPS     (SI), X12
	PXOR       X0, X12
	PXOR       X12, X11
	AESENC     X1, X11
	AESENC     X2, X11
	AESENC     X3, X11
	AESENC     X4, X11
	AESENC     X5, X11
	AESENC     X6, X11
	AESENC     X7, X11
	AESENC     X8, X11
	AESENC     X9, X11
	AESENCLAST X10, X11
	ADDQ       $16, SI
	DECQ       CX
	JNZ        loop

	MOVUPS X11, (DX)

done:
	RET
