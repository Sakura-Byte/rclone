package alist

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"

	"github.com/rclone/rclone/fs"
	fshash "github.com/rclone/rclone/fs/hash"
)

// gcidHash implements PikPak / Xunlei GCID hashing matching OpenList's pkg/utils/hash/gcid.go.
type gcidHash struct {
	hash      hash.Hash
	hashState hash.Hash
	blockSize int
	offset    int
}

func newGCIDHash(size int64) hash.Hash {
	var psize int64 = 0x40000
	for float64(size)/float64(psize) > 0x200 && psize < 0x200000 {
		psize = psize << 1
	}
	return &gcidHash{
		hash:      sha1.New(),
		hashState: sha1.New(),
		blockSize: int(psize),
	}
}

func (h *gcidHash) Write(p []byte) (n int, err error) {
	n = len(p)
	for len(p) > 0 {
		if h.offset < h.blockSize {
			take := h.blockSize - h.offset
			if take > len(p) {
				take = len(p)
			}
			_, _ = h.hashState.Write(p[:take])
			h.offset += take
			p = p[take:]
		}
		if h.offset >= h.blockSize {
			_, _ = h.hash.Write(h.hashState.Sum(nil))
			h.hashState.Reset()
			h.offset = 0
		}
	}
	return n, nil
}

func (h *gcidHash) Sum(b []byte) []byte {
	if h.offset != 0 {
		if hm, ok := h.hash.(encoding.BinaryMarshaler); ok {
			if hum, ok := h.hash.(encoding.BinaryUnmarshaler); ok {
				state, _ := hm.MarshalBinary()
				defer func() { _ = hum.UnmarshalBinary(state) }()
				_, _ = h.hash.Write(h.hashState.Sum(nil))
			}
		}
	}
	return h.hash.Sum(b)
}

func (h *gcidHash) Reset() {
	h.hash.Reset()
	h.hashState.Reset()
	h.offset = 0
}

func (h *gcidHash) Size() int      { return h.hash.Size() }
func (h *gcidHash) BlockSize() int { return h.blockSize }

// uploadSource abstracts hash/range probing and upload stream reading without
// double-reading non-seekable streams or exceeding bounded RAM limits.
type uploadSource struct {
	in              io.Reader
	src             fs.ObjectInfo
	size            int64
	hashMemoryLimit int64
	noBuffer        bool

	spooled  bool
	memBuf   []byte
	tempFile *os.File
}

func newUploadSource(in io.Reader, src fs.ObjectInfo, opt Options) *uploadSource {
	limit := int64(opt.HashMemoryLimit)
	if limit <= 0 {
		limit = int64(defaultHashMemoryLimit)
	}
	return &uploadSource{
		in:              in,
		src:             src,
		size:            src.Size(),
		hashMemoryLimit: limit,
		noBuffer:        opt.NoBuffer,
	}
}

func (s *uploadSource) CanProbe() bool {
	if _, ok := s.src.(fs.Object); ok {
		return true
	}
	return !s.noBuffer
}

func isSlowHashSource(src fs.ObjectInfo) bool {
	if obj, ok := src.(fs.Object); ok && obj.Fs() != nil {
		return obj.Fs().Features().SlowHash
	}
	return false
}

func (s *uploadSource) InitialHashes(ctx context.Context) map[string]string {
	out := make(map[string]string)
	if s.src == nil || isSlowHashSource(s.src) {
		return out
	}
	var (
		supported    fshash.Set
		hasSupported bool
	)
	if obj, ok := s.src.(fs.Object); ok && obj.Fs() != nil {
		supported = obj.Fs().Hashes()
		hasSupported = true
	}
	for name, ty := range map[string]fshash.Type{
		"md5":    fshash.MD5,
		"sha1":   fshash.SHA1,
		"sha256": fshash.SHA256,
	} {
		if hasSupported && !supported.Contains(ty) {
			continue
		}
		if h, err := s.src.Hash(ctx, ty); err == nil && h != "" {
			out[name] = strings.ToLower(h)
		}
	}
	return out
}

func (s *uploadSource) Close() {
	if s.tempFile != nil {
		name := s.tempFile.Name()
		_ = s.tempFile.Close()
		_ = os.Remove(name)
		s.tempFile = nil
	}
	s.memBuf = nil
}

func (s *uploadSource) ensureSpooled() error {
	if s.spooled {
		return nil
	}
	if s.noBuffer {
		return errors.New("no_buffer is set and source does not support range/reopen probing")
	}
	if s.size >= 0 && s.size <= s.hashMemoryLimit {
		buf := make([]byte, 0, s.size)
		b := bytes.NewBuffer(buf)
		n, err := io.Copy(b, s.in)
		if err != nil {
			return fmt.Errorf("spool upload stream in memory: %w", err)
		}
		if s.size < 0 {
			s.size = n
		}
		s.memBuf = b.Bytes()
		s.spooled = true
		return nil
	}

	tmp, err := os.CreateTemp("", "rclone-openlist-du-*")
	if err != nil {
		return fmt.Errorf("create temp spool file: %w", err)
	}
	n, err := io.Copy(tmp, s.in)
	if err != nil {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("spool upload stream to temp file: %w", err)
	}
	if s.size < 0 {
		s.size = n
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	s.tempFile = tmp
	s.spooled = true
	return nil
}

func (s *uploadSource) UploadReader() (io.Reader, error) {
	if !s.spooled {
		return s.in, nil
	}
	if s.tempFile != nil {
		if _, err := s.tempFile.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		return s.tempFile, nil
	}
	return bytes.NewReader(s.memBuf), nil
}

func (s *uploadSource) openSection(ctx context.Context, offset, length int64) (io.ReadCloser, error) {
	if s.spooled {
		if s.tempFile != nil {
			if length < 0 {
				length = s.size - offset
			}
			return io.NopCloser(io.NewSectionReader(s.tempFile, offset, length)), nil
		}
		end := int64(len(s.memBuf))
		if length >= 0 && offset+length < end {
			end = offset + length
		}
		if offset > int64(len(s.memBuf)) {
			offset = int64(len(s.memBuf))
		}
		return io.NopCloser(bytes.NewReader(s.memBuf[offset:end])), nil
	}
	obj, ok := s.src.(fs.Object)
	if ok {
		var opts []fs.OpenOption
		if length >= 0 {
			if length == 0 {
				return io.NopCloser(bytes.NewReader(nil)), nil
			}
			opts = append(opts, &fs.RangeOption{Start: offset, End: offset + length - 1})
		}
		rc, err := obj.Open(ctx, opts...)
		if err == nil {
			return rc, nil
		}
	}
	if err := s.ensureSpooled(); err != nil {
		return nil, err
	}
	return s.openSection(ctx, offset, length)
}

func newHasherByAlgo(algo string, size int64) (hash.Hash, error) {
	switch strings.ToLower(algo) {
	case "md5":
		return md5.New(), nil
	case "sha1":
		return sha1.New(), nil
	case "sha256":
		return sha256.New(), nil
	case "gcid":
		return newGCIDHash(size), nil
	default:
		return nil, fmt.Errorf("unsupported probe hash algo %q", algo)
	}
}

type prefixHashWriter struct {
	h   hash.Hash
	rem int64
}

func (w *prefixHashWriter) Write(p []byte) (int, error) {
	if w.rem <= 0 {
		return len(p), nil
	}
	n := int64(len(p))
	if n > w.rem {
		n = w.rem
	}
	if _, err := w.h.Write(p[:n]); err != nil {
		return 0, err
	}
	w.rem -= n
	return len(p), nil
}

func (s *uploadSource) FulfillProbes(ctx context.Context, probes []DirectUploadProbeSpec) (map[string]string, error) {
	out := make(map[string]string, len(probes))
	handled := make([]bool, len(probes))

	type hashProbeTarget struct {
		idx int
		id  string
		h   hash.Hash
	}
	var fullHashTargets []hashProbeTarget
	slowHash := isSlowHashSource(s.src)

	for i, p := range probes {
		if p.Kind != "hash" {
			continue
		}
		if !slowHash {
			if val, ok := s.trySourceHash(ctx, p.Algo); ok {
				out[p.ID] = val
				handled[i] = true
				continue
			}
		}
		h, err := newHasherByAlgo(p.Algo, s.size)
		if err != nil {
			return nil, err
		}
		fullHashTargets = append(fullHashTargets, hashProbeTarget{idx: i, id: p.ID, h: h})
		handled[i] = true
	}

	if len(fullHashTargets) > 0 {
		var writers []io.Writer
		var allTargets []hashProbeTarget
		for _, t := range fullHashTargets {
			writers = append(writers, t.h)
			allTargets = append(allTargets, t)
		}
		// Fold offset-0 range_hash probes (e.g. 115's pre_sha1_128k) into the same single read pass.
		for i, p := range probes {
			if handled[i] || p.Kind != "range_hash" || p.Offset != 0 || p.Length < 0 {
				continue
			}
			limit := p.Length
			if s.size >= 0 && limit > s.size {
				limit = s.size
			}
			h, err := newHasherByAlgo(p.Algo, limit)
			if err != nil {
				return nil, err
			}
			writers = append(writers, &prefixHashWriter{h: h, rem: limit})
			allTargets = append(allTargets, hashProbeTarget{idx: i, id: p.ID, h: h})
			handled[i] = true
		}

		rc, err := s.openSection(ctx, 0, -1)
		if err != nil {
			return nil, err
		}
		_, copyErr := io.Copy(io.MultiWriter(writers...), rc)
		_ = rc.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		for _, t := range allTargets {
			out[t.id] = hex.EncodeToString(t.h.Sum(nil))
		}
	}

	for i, p := range probes {
		if handled[i] {
			continue
		}
		switch p.Kind {
		case "range_hash":
			rc, err := s.openSection(ctx, p.Offset, p.Length)
			if err != nil {
				return nil, err
			}
			h, err := newHasherByAlgo(p.Algo, p.Length)
			if err != nil {
				_ = rc.Close()
				return nil, err
			}
			_, copyErr := io.CopyN(h, rc, p.Length)
			_ = rc.Close()
			if copyErr != nil && !errors.Is(copyErr, io.EOF) {
				return nil, copyErr
			}
			out[p.ID] = hex.EncodeToString(h.Sum(nil))

		case "range_base64":
			rc, err := s.openSection(ctx, p.Offset, p.Length)
			if err != nil {
				return nil, err
			}
			buf := make([]byte, p.Length)
			n, readErr := io.ReadFull(rc, buf)
			_ = rc.Close()
			if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
				return nil, readErr
			}
			out[p.ID] = base64.StdEncoding.EncodeToString(buf[:n])

		default:
			return nil, fmt.Errorf("unsupported probe kind %q", p.Kind)
		}
	}
	return out, nil
}

func (s *uploadSource) trySourceHash(ctx context.Context, algo string) (string, bool) {
	if s.src == nil || isSlowHashSource(s.src) {
		return "", false
	}
	var ty fshash.Type
	switch strings.ToLower(algo) {
	case "md5":
		ty = fshash.MD5
	case "sha1":
		ty = fshash.SHA1
	case "sha256":
		ty = fshash.SHA256
	default:
		return "", false
	}
	if obj, ok := s.src.(fs.Object); ok && obj.Fs() != nil && !obj.Fs().Hashes().Contains(ty) {
		return "", false
	}
	h, err := s.src.Hash(ctx, ty)
	if err != nil || h == "" {
		return "", false
	}
	return strings.ToLower(h), true
}
