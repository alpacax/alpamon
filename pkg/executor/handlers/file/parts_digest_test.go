package file

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// referencePartsSHA256 computes the composite value without partsDigest.
func referencePartsSHA256(data []byte, partSize int) string {
	var digests []byte
	count := 0
	for len(data) > 0 {
		n := min(partSize, len(data))
		sum := sha256.Sum256(data[:n])
		digests = append(digests, sum[:]...)
		data = data[n:]
		count++
	}
	sum := sha256.Sum256(digests)
	return fmt.Sprintf("%s-%d", base64.StdEncoding.EncodeToString(sum[:]), count)
}

func TestPartsDigest(t *testing.T) {
	const partSize = 1000
	for _, size := range []int{1, 999, 1000, 1001, 2000, 2999, 3000} {
		data := bytes.Repeat([]byte("0123456789abc"), size/13+1)[:size]
		want := partsReport{int64(size), fmt.Sprintf("%x", sha256.Sum256(data)), referencePartsSHA256(data, partSize)}
		assert.Equal(t, int64((size+partSize-1)/partSize), partCount(int64(size), partSize))

		for _, chunk := range []int{1, 7, 1000, 2500, size} {
			digest := newPartsDigest(partSize)
			for rest := data; len(rest) > 0; {
				n, err := digest.Write(rest[:min(chunk, len(rest))])
				require.NoError(t, err)
				rest = rest[n:]
			}
			digest.finish()
			assert.Equal(t, want, *digest.report(), "size %d in writes of %d", size, chunk)
		}

		digest := newPartsDigest(partSize)
		for rest := data; len(rest) > 0; {
			part := rest[:min(partSize, len(rest))]
			sum := sha256.Sum256(part)
			assert.Equal(t, sum[:], digest.addPart(part))
			rest = rest[len(part):]
		}
		assert.Equal(t, want, *digest.report(), "size %d in parts", size)
	}
}
