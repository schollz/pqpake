package pqpake

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"github.com/cloudflare/circl/group"
	"math/big"
	"testing"
)

// Independent field/mapping implementation used only as a test oracle. CIRCL's
// variable-time group.P384 mapping is never used by the package itself.
func TestP384MappingAgainstIndependentOracle(t *testing.T) {
	c, _ := CPaceOQUAKEP384MLKEM1024.config()
	for n := 0; n < 128; n++ {
		data := make([]byte, n*2)
		if _, e := rand.Read(data); e != nil {
			t.Fatal(e)
		}
		str := generatorString(c.dsi(), data, []byte("secret context"), []byte("public context"))
		want, e := group.P384.HashToElementNonUniform(str, append(c.dsi(), []byte("_DST")...)).MarshalBinary()
		if e != nil {
			t.Fatal(e)
		}
		got, e := p384Generator(str)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(want, got) {
			t.Fatalf("P-384 mapping disagrees at password length %d", len(data))
		}
	}
}
func TestPublishedPointValidation(t *testing.T) {
	var raw map[string]json.RawMessage
	loadJSON(t, "testdata/cpace.json", &raw)
	for _, entry := range []struct {
		name, group string
		suite       Suite
	}{
		{"P384", "G_NistP384", CPaceOQUAKEP384MLKEM1024},
		{"X25519", "G_25519", CPaceOQUAKEX25519MLKEM1024},
	} {
		t.Run(entry.name, func(t *testing.T) {
			var pointObjects map[string]json.RawMessage
			points := make(map[string]string)
			field := "X25519_points"
			if entry.name == "P384" {
				field = "G_NistP384_points"
			}
			if e := json.Unmarshal(raw[field], &pointObjects); e != nil {
				t.Fatal(e)
			}
			var base map[string]string
			if e := json.Unmarshal(raw[entry.group], &base); e != nil {
				t.Fatal(e)
			}
			c, _ := entry.suite.config()
			for name, obj := range pointObjects {
				if name == "Valid" {
					var v map[string]string
					if e := json.Unmarshal(obj, &v); e != nil {
						t.Fatal(e)
					}
					got, e := c.multiply(unhex(v["s"]), unhex(v["X"]), true)
					if e != nil {
						t.Fatal(e)
					}
					equalHex(t, "validated shared coordinate", got, v["G.scalar_mult_vfy(s,X) (only X-coordinate)"])
					continue
				}
				var point string
				if e := json.Unmarshal(obj, &point); e != nil {
					t.Fatal(e)
				}
				points[name] = point
			}
			scalar := unhex(base["ya"])
			if entry.name == "X25519" {
				scalar = unhex("af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff")
			}
			validMontgomery := map[string]bool{"Invalid Y6": true, "Invalid Y8": true, "Invalid Y9": true, "Invalid Y10": true, "Invalid Y11": true}
			for name, point := range points {
				_, e := c.multiply(scalar, unhex(point), true)
				valid := name == "Valid" || entry.name == "X25519" && validMontgomery[name]
				if valid && e != nil {
					t.Errorf("%s unexpectedly rejected: %v", name, e)
				}
				if !valid && e == nil {
					t.Errorf("%s unexpectedly accepted", name)
				}
			}
		})
	}
}

type edgeMultiplier struct {
	systemRandom
	max bool
}

func (e edgeMultiplier) multiplier(_ int, max []byte) ([]byte, error) {
	if e.max {
		return append([]byte(nil), max...), nil
	}
	return make([]byte, 17), nil
}
func TestKemeleonEncodingExtremes(t *testing.T) {
	for _, s := range []Suite{OQUAKE768, OQUAKE1024} {
		c, _ := s.config()
		for range 8 {
			seed := make([]byte, 64)
			rand.Read(seed)
			pk, _ := c.kem().DeriveKeyPair(seed)
			raw, e := pk.MarshalBinary()
			if e != nil {
				t.Fatal(e)
			}
			for _, max := range []bool{false, true} {
				encoded, e := encodeKemeleon(raw, c.k, edgeMultiplier{max: max})
				if e != nil {
					t.Fatal(e)
				}
				decoded, e := decodeKemeleon(encoded, c.k)
				if e != nil || !bytes.Equal(raw, decoded) {
					t.Fatal("boundary multiplier failed", e)
				}
			}
		}
	}
}
func TestKemeleonDecodeAgainstIntegerOracle(t *testing.T) {
	q := big.NewInt(3329)
	for _, k := range []int{3, 4} {
		for range 8 {
			upk := make([]byte, 391*k+32)
			rand.Read(upk)
			decoded, e := decodeKemeleon(upk, k)
			if e != nil {
				t.Fatal(e)
			}
			for j := range k {
				n := new(big.Int).SetBytes(reverse(upk[j*391 : (j+1)*391]))
				var coeff [256]uint16
				for x := range 256 {
					rem := new(big.Int)
					n.QuoRem(n, q, rem)
					coeff[x] = uint16(rem.Uint64())
				}
				var packed []byte
				for x := range 128 {
					a, b := coeff[2*x], coeff[2*x+1]
					packed = append(packed, byte(a), byte(a>>8)|byte(b<<4), byte(b>>4))
				}
				if !bytes.Equal(decoded[j*384:(j+1)*384], packed) {
					t.Fatal("incorrect base-q conversion")
				}
			}
			if !bytes.Equal(upk[k*391:], decoded[k*384:]) {
				t.Fatal("rho changed")
			}
		}
	}
}
