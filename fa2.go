package fa2

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"time"
)

type FA2 struct {
	key []byte
}

func (f *FA2) Code() uint32 {
	h := hmac.New(sha1.New, f.key)
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(time.Now().Unix())/30)
	h.Write(b)
	s := h.Sum(nil)
	return binary.BigEndian.Uint32(s[s[len(s)-1]&0x0F:]) & 0x7FFFFFFF
}

func New(key string) (*FA2, error) {
	b, err := base32.StdEncoding.DecodeString(key)
	if err != nil {
		return nil, err
	}
	return &FA2{b}, nil
}
