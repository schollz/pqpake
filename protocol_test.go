package pqpake

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"io"
	"sync"
	"testing"
)

var allSuites = []Suite{OQUAKE1024, OQUAKE768, CPaceOQUAKEX25519MLKEM1024, CPaceOQUAKEX25519MLKEM768, CPaceOQUAKEP384MLKEM1024}

func exchange(t *testing.T, s Suite, pubA, pubB, secA, secB, passA, passB []byte) (Result, Result) {
	t.Helper()
	i, m1, e := s.Start(passA, pubA, secA)
	if e != nil {
		t.Fatal(e)
	}
	defer i.Destroy()
	r, m2, e := s.Respond(passB, pubB, secB, m1)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Destroy()
	a, m3, e := i.Finish(m2)
	if e != nil {
		t.Fatal(e)
	}
	b, e := r.Finish(m3)
	if e != nil {
		t.Fatal(e)
	}
	n1, n2, n3, e := s.MessageSizes()
	if e != nil || len(m1) != n1 || len(m2) != n2 || len(m3) != n3 {
		t.Fatal("incorrect wire lengths")
	}
	return a, b
}
func TestEverySuiteAgreementAndMismatch(t *testing.T) {
	for _, s := range allSuites {
		t.Run(s.String(), func(t *testing.T) {
			pub, e := EncodePublicContext([]byte("unique session"), []byte("receiver"), []byte("sender"))
			if e != nil {
				t.Fatal(e)
			}
			p, sec := []byte("a short temporary code"), []byte("secret context")
			a, b := exchange(t, s, pub, pub, sec, sec, p, p)
			if a != b {
				t.Fatal("matching peers disagree")
			}
			for _, name := range []string{"password", "public context", "secret context"} {
				t.Run(name, func(t *testing.T) {
					p2, pub2, sec2 := p, pub, sec
					switch name {
					case "password":
						p2 = []byte("other password")
					case "public context":
						pub2 = []byte("other session")
					case "secret context":
						sec2 = []byte("other secret")
					}
					a, b := exchange(t, s, pub, pub2, sec, sec2, p, p2)
					if hmac.Equal(a.Key[:], b.Key[:]) {
						t.Fatal("mismatched inputs produced matching keys")
					}
				})
			}
			// Empty contexts and an empty PRS are protocol-valid; policy belongs to callers.
			a, b = exchange(t, s, nil, nil, nil, nil, nil, nil)
			if a != b {
				t.Fatal("empty contexts disagree")
			}
		})
	}
}
func TestRejectMalformedMessages(t *testing.T) {
	for _, s := range allSuites {
		t.Run(s.String(), func(t *testing.T) {
			p := []byte("password")
			i, m1, e := s.Start(p, nil, nil)
			if e != nil {
				t.Fatal(e)
			}
			i.Destroy()
			for _, bad := range [][]byte{nil, m1[:len(m1)-1], append(append([]byte(nil), m1...), 0)} {
				if _, _, e := s.Respond(p, nil, nil, bad); !errors.Is(e, ErrMessage) {
					t.Fatal("accepted malformed message 1", e)
				}
			}
			for _, delta := range []int{-1, 1} {
				i, m1, e := s.Start(p, nil, nil)
				if e != nil {
					t.Fatal(e)
				}
				r, m2, e := s.Respond(p, nil, nil, m1)
				if e != nil {
					t.Fatal(e)
				}
				r.Destroy()
				bad := append(append([]byte(nil), m2...), 0)
				if delta < 0 {
					bad = m2[:len(m2)-1]
				}
				if _, _, e = i.Finish(bad); !errors.Is(e, ErrMessage) {
					t.Fatal("accepted malformed message 2", e)
				}
				if _, _, e = i.Finish(m2); !errors.Is(e, ErrState) {
					t.Fatal("state reused after malformed message", e)
				}
			}
			i, m1, e = s.Start(p, nil, nil)
			if e != nil {
				t.Fatal(e)
			}
			r, m2, e := s.Respond(p, nil, nil, m1)
			if e != nil {
				t.Fatal(e)
			}
			_, m3, e := i.Finish(m2)
			if e != nil {
				t.Fatal(e)
			}
			bad := append(append([]byte(nil), m3...), 0)
			if _, e = r.Finish(bad); !errors.Is(e, ErrMessage) {
				t.Fatal("accepted malformed message 3", e)
			}
			if _, e = r.Finish(m3); !errors.Is(e, ErrState) {
				t.Fatal("responder state reused", e)
			}
		})
	}
}
func TestRejectInvalidCPacePoints(t *testing.T) {
	for _, s := range allSuites {
		c, _ := s.config()
		if c.pointSize == 0 {
			continue
		}
		t.Run(s.String(), func(t *testing.T) {
			for _, point := range [][]byte{make([]byte, c.pointSize), bytes.Repeat([]byte{255}, c.pointSize)} {
				// X25519 accepts certain noncanonical encodings, so all-ff is tested
				// only for P-384. Its all-zero coordinate is always rejected.
				if c.pointSize == 32 && point[0] == 255 {
					continue
				}
				if _, _, e := s.Respond([]byte("code"), nil, nil, lv(point)); !errors.Is(e, ErrPoint) {
					t.Fatal("accepted invalid initiator point", e)
				}
				i, m1, e := s.Start([]byte("code"), nil, nil)
				if e != nil {
					t.Fatal(e)
				}
				r, m2, e := s.Respond([]byte("code"), nil, nil, m1)
				if e != nil {
					t.Fatal(e)
				}
				r.Destroy()
				copy(m2[2:2+c.pointSize], point)
				if _, _, e := i.Finish(m2); !errors.Is(e, ErrPoint) {
					t.Fatal("accepted invalid responder point", e)
				}
			}
			i, m1, e := s.Start([]byte("code"), nil, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer i.Destroy()
			m1[1]--
			if _, _, e := s.Respond([]byte("code"), nil, nil, m1); !errors.Is(e, ErrMessage) {
				t.Fatal("accepted invalid point length prefix", e)
			}
		})
	}
}
func TestConfirmationMismatchReturnsUnrelatedKey(t *testing.T) {
	for _, s := range allSuites {
		t.Run(s.String(), func(t *testing.T) {
			i, m1, e := s.Start([]byte("password"), nil, nil)
			if e != nil {
				t.Fatal(e)
			}
			r, m2, e := s.Respond([]byte("password"), nil, nil, m1)
			if e != nil {
				t.Fatal(e)
			}
			if s == OQUAKE768 || s == OQUAKE1024 {
				m2[len(m2)-1] ^= 1
			}
			a, m3, e := i.Finish(m2)
			if e != nil {
				t.Fatal("password-check oracle", e)
			}
			if len(m3) > 0 {
				m3[len(m3)-1] ^= 1
			}
			b, e := r.Finish(m3)
			if e != nil {
				t.Fatal("password-check oracle", e)
			}
			if hmac.Equal(a.Key[:], b.Key[:]) {
				t.Fatal("tampered confirmation accepted")
			}
		})
	}
}
func TestStatesConsumedAndConcurrent(t *testing.T) {
	var zeroI Initiator
	var zeroR Responder
	if _, _, e := zeroI.Finish(nil); !errors.Is(e, ErrState) {
		t.Fatal(e)
	}
	if _, e := zeroR.Finish(nil); !errors.Is(e, ErrState) {
		t.Fatal(e)
	}
	zeroI.Destroy()
	zeroR.Destroy()
	i, m1, e := CPaceOQUAKEP384MLKEM1024.Start([]byte("code"), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	r, m2, e := CPaceOQUAKEP384MLKEM1024.Respond([]byte("code"), nil, nil, m1)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Destroy()
	var wg sync.WaitGroup
	ch := make(chan error, 2)
	for range 2 {
		wg.Go(func() { _, _, e := i.Finish(m2); ch <- e })
	}
	wg.Wait()
	close(ch)
	success, used := 0, 0
	for e := range ch {
		if e == nil {
			success++
		} else if errors.Is(e, ErrState) {
			used++
		} else {
			t.Fatal(e)
		}
	}
	if success != 1 || used != 1 {
		t.Fatalf("state consumed incorrectly: %d/%d", success, used)
	}
	i.Destroy()
	i.Destroy()
}
func TestContextAndSuiteValidation(t *testing.T) {
	if _, _, e := Suite(0).Start(nil, nil, nil); !errors.Is(e, ErrSuite) {
		t.Fatal(e)
	}
	if _, _, e := Suite(255).Respond(nil, nil, nil, nil); !errors.Is(e, ErrSuite) {
		t.Fatal(e)
	}
	if _, _, _, e := Suite(0).MessageSizes(); !errors.Is(e, ErrSuite) {
		t.Fatal(e)
	}
	huge := make([]byte, 65536)
	for _, s := range allSuites {
		if _, _, e := s.Start(nil, huge, nil); !errors.Is(e, ErrContext) {
			t.Fatal(e)
		}
		if _, _, e := s.Respond(nil, nil, huge, nil); !errors.Is(e, ErrContext) {
			t.Fatal(e)
		}
	}
	if _, e := EncodePublicContext(huge, nil, nil); !errors.Is(e, ErrContext) {
		t.Fatal(e)
	}
	if _, e := EncodePublicContext(make([]byte, 65524), nil, nil); !errors.Is(e, ErrContext) {
		t.Fatal(e)
	}
	if b, e := EncodePublicContext(make([]byte, 65523), nil, nil); e != nil || len(b) != 65535 {
		t.Fatal(e)
	}
}

type failingRandom struct{}

func (failingRandom) bytes(string, int) ([]byte, error)      { return nil, io.ErrUnexpectedEOF }
func (failingRandom) multiplier(int, []byte) ([]byte, error) { return nil, io.ErrUnexpectedEOF }
func TestEntropyFailure(t *testing.T) {
	for _, s := range allSuites {
		if _, _, e := s.start(nil, nil, nil, failingRandom{}); !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatal("lost entropy error", e)
		}
		i, m1, e := s.Start([]byte("code"), nil, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer i.Destroy()
		if _, _, e := s.respond([]byte("code"), nil, nil, m1, failingRandom{}); !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatal("lost entropy error", e)
		}
	}
}
