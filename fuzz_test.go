package pqpake

import (
	"bytes"
	"errors"
	"testing"
)

func FuzzKemeleonBinary(f *testing.F) {
	f.Add(uint8(3), make([]byte, 1205))
	f.Add(uint8(4), bytes.Repeat([]byte{255}, 1596))
	f.Add(uint8(4), []byte{0})
	f.Fuzz(func(t *testing.T, kByte uint8, data []byte) {
		k := 3 + int(kByte&1)
		raw, e := decodeKemeleon(data, k)
		if len(data) != 391*k+32 {
			if !errors.Is(e, ErrMessage) {
				t.Fatal("accepted invalid encoding length", e)
			}
			return
		}
		if e != nil {
			t.Fatal(e)
		}
		s := OQUAKE768
		if k == 4 {
			s = OQUAKE1024
		}
		c, _ := s.config()
		if _, e := c.kem().UnmarshalBinaryPublicKey(raw); e != nil {
			t.Fatal("binary encoding decoded to an invalid public key", e)
		}
	})
}
func FuzzRespond(f *testing.F) {
	f.Add(uint8(0), []byte{})
	f.Add(uint8(4), []byte{0, 97})
	for idx, s := range allSuites {
		i, m, e := s.Start([]byte("fuzz password"), nil, nil)
		if e != nil {
			f.Fatal(e)
		}
		i.Destroy()
		f.Add(uint8(idx), m)
	}
	f.Fuzz(func(t *testing.T, selector uint8, msg []byte) {
		s := allSuites[int(selector)%len(allSuites)]
		r, m2, e := s.Respond([]byte("fuzz password"), nil, nil, msg)
		if e == nil {
			defer r.Destroy()
			_, n2, _, _ := s.MessageSizes()
			if len(m2) != n2 {
				t.Fatal("incorrect response length")
			}
		}
	})
}
func FuzzFinish(f *testing.F) {
	f.Add(uint8(0), []byte{})
	f.Add(uint8(4), []byte{0, 97})
	for idx, s := range allSuites {
		i, m1, e := s.Start([]byte("fuzz password"), nil, nil)
		if e != nil {
			f.Fatal(e)
		}
		i.Destroy()
		r, m2, e := s.Respond([]byte("fuzz password"), nil, nil, m1)
		if e != nil {
			f.Fatal(e)
		}
		r.Destroy()
		f.Add(uint8(idx), m2)
	}
	f.Fuzz(func(t *testing.T, selector uint8, msg []byte) {
		s := allSuites[int(selector)%len(allSuites)]
		i, _, e := s.Start([]byte("fuzz password"), nil, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer i.Destroy()
		_, last, e := i.Finish(msg)
		if e == nil {
			_, _, n3, _ := s.MessageSizes()
			if len(last) != n3 {
				t.Fatal("incorrect final message length")
			}
		}
		if _, _, e = i.Finish(msg); !errors.Is(e, ErrState) {
			t.Fatal("state reused", e)
		}
	})
}
