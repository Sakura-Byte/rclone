package alist

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MEGA's /cs API answers bursts from busy (e.g. datacenter) IPs with HTTP 402 and an X-Hashcash
// challenge. This is the same proof-of-work the MEGA web client solves (gencash).

const (
	hashcashReplications = 262144
	hashcashSlotSize     = 48
)

// hashcashSem bounds concurrent solves: each one needs a ~12.5 MiB buffer.
var hashcashSem = make(chan struct{}, 1)

func parseHashcashHeader(header string) (easiness int, token string, ok bool) {
	parts := strings.Split(strings.TrimSpace(header), ":")
	if len(parts) < 4 || parts[0] != "1" {
		return 0, "", false
	}
	e, err := strconv.Atoi(parts[1])
	if err != nil || e < 0 || e > 255 {
		return 0, "", false
	}
	return e, parts[3], true
}

// solveHashcash returns the X-Hashcash request header value answering challenge.
func solveHashcash(ctx context.Context, challenge string) (string, error) {
	easiness, token, ok := parseHashcashHeader(challenge)
	if !ok {
		return "", fmt.Errorf("unsupported X-Hashcash challenge %q", challenge)
	}
	tokenBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(token, "="))
	if err != nil {
		return "", fmt.Errorf("decode X-Hashcash token: %w", err)
	}
	select {
	case hashcashSem <- struct{}{}:
		defer func() { <-hashcashSem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}

	slot := make([]byte, hashcashSlotSize)
	copy(slot, tokenBytes)
	buf := make([]byte, 4+hashcashReplications*hashcashSlotSize)
	for i := 0; i < hashcashReplications; i++ {
		copy(buf[4+i*hashcashSlotSize:], slot)
	}
	threshold := uint32((((easiness & 63) << 1) + 1) << ((easiness>>6)*7 + 3))
	for counter := uint32(0); ; counter++ {
		if counter%256 == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}
		binary.LittleEndian.PutUint32(buf[:4], counter)
		sum := sha256.Sum256(buf)
		if binary.BigEndian.Uint32(sum[:4]) <= threshold {
			return "1:" + token + ":" + base64.RawURLEncoding.EncodeToString(buf[:4]), nil
		}
		if counter == ^uint32(0) {
			return "", errors.New("hashcash search space exhausted")
		}
	}
}
