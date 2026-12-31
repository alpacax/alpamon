package file

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"hash"
	"strconv"
)

// partsDigest hashes a file twice in one pass: as a whole, and as the parts of
// partSize bytes storage holds it in.
type partsDigest struct {
	partSize int64
	size     int64
	whole    hash.Hash
	part     hash.Hash
	filled   int64 // bytes in part
	parts    hash.Hash
	count    int64
}

func newPartsDigest(partSize int64) *partsDigest {
	return &partsDigest{partSize: partSize, whole: sha256.New(), part: sha256.New(), parts: sha256.New()}
}

// Write never fails.
func (d *partsDigest) Write(p []byte) (int, error) {
	n := len(p)
	_, _ = d.whole.Write(p)
	d.size += int64(n)
	for len(p) > 0 {
		chunk := p[:min(int64(len(p)), d.partSize-d.filled)]
		_, _ = d.part.Write(chunk)
		d.filled += int64(len(chunk))
		p = p[len(chunk):]
		if d.filled == d.partSize {
			d.endPart()
		}
	}
	return n, nil
}

func (d *partsDigest) endPart() []byte {
	sum := d.part.Sum(nil)
	d.part.Reset()
	d.filled = 0
	_, _ = d.parts.Write(sum)
	d.count++
	return sum
}

// addPart hashes one whole part and returns its SHA-256. A digest takes either
// addPart or Write, not both.
func (d *partsDigest) addPart(part []byte) []byte {
	_, _ = d.whole.Write(part)
	d.size += int64(len(part))
	_, _ = d.part.Write(part)
	return d.endPart()
}

// finish closes a short last part. Call it once, after the last byte.
func (d *partsDigest) finish() {
	if d.filled > 0 {
		d.endPart()
	}
}

// partsSHA256 is the composite value S3 reports for an object stored in parts:
// the base64 SHA-256 of the part digests, a dash and the number of parts.
func (d *partsDigest) partsSHA256() string {
	return base64.StdEncoding.EncodeToString(d.parts.Sum(nil)) + "-" + strconv.FormatInt(d.count, 10)
}

func (d *partsDigest) report() *partsReport {
	return &partsReport{size: d.size, sha256: fmt.Sprintf("%x", d.whole.Sum(nil)), partsSHA256: d.partsSHA256()}
}

// partsReport is what a finished transfer in parts tells the server.
type partsReport struct {
	size        int64
	sha256      string
	partsSHA256 string
}

// partCount returns how many parts of partSize bytes hold size bytes.
func partCount(size, partSize int64) int64 {
	return (size-1)/partSize + 1
}
