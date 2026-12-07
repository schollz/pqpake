package pqpake

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

type vector struct {
	Name         string                     `json:"name"`
	Inputs       map[string]string          `json:"inputs"`
	Randomness   map[string]json.RawMessage `json:"randomness"`
	Intermediate map[string]string          `json:"intermediate"`
	Messages     map[string]string          `json:"messages"`
	Outputs      map[string]string          `json:"outputs"`
}
type vectorFile struct {
	Configuration string   `json:"configuration"`
	Vectors       []vector `json:"vectors"`
}

func unhex(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func loadJSON(t *testing.T, path string, out any) {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, out); e != nil {
		t.Fatal(e)
	}
}
func equalHex(t *testing.T, label string, got []byte, want string) {
	t.Helper()
	if !bytes.Equal(got, unhex(want)) {
		t.Fatalf("%s: got %x, want %s", label, got, want)
	}
}

type vectorRandom struct {
	t      *testing.T
	values map[string]json.RawMessage
}

func (v vectorRandom) bytes(label string, n int) ([]byte, error) {
	if label == "random_key" {
		return bytes.Repeat([]byte{0xa5}, n), nil
	}
	var s string
	if e := json.Unmarshal(v.values[label], &s); e != nil {
		v.t.Fatalf("missing randomness %s: %v", label, e)
	}
	b := unhex(s)
	if len(b) != n {
		v.t.Fatalf("%s randomness length: %d, want %d", label, len(b), n)
	}
	return b, nil
}
func (v vectorRandom) multiplier(index int, max []byte) ([]byte, error) {
	var ms []string
	if e := json.Unmarshal(v.values["kemeleon_m"], &ms); e != nil {
		v.t.Fatal(e)
	}
	m, ok := new(big.Int).SetString(ms[index], 10)
	if !ok || m.Sign() < 0 || m.Cmp(new(big.Int).SetBytes(max)) > 0 {
		v.t.Fatal("invalid vector multiplier")
	}
	return m.FillBytes(make([]byte, 17)), nil
}
func TestDraft04MLBUASKEMVectors(t *testing.T) {
	var vs []vector
	loadJSON(t, "testdata/ml-bua-skem.json", &vs)
	for index, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			suite := OQUAKE768
			if index == 1 {
				suite = OQUAKE1024
			}
			c, _ := suite.config()
			rng := vectorRandom{t, v.Randomness}
			seed, _ := rng.bytes("keygen_seed", 64)
			pk, sk := c.kem().DeriveKeyPair(seed)
			raw, e := pk.MarshalBinary()
			if e != nil {
				t.Fatal(e)
			}
			upk, e := encodeKemeleon(raw, c.k, rng)
			if e != nil {
				t.Fatal(e)
			}
			equalHex(t, "uniform public key", upk, v.Outputs["upk"])
			decoded, e := decodeKemeleon(upk, c.k)
			if e != nil || !bytes.Equal(raw, decoded) {
				t.Fatal("Kemeleon decode failed", e)
			}
			pub, e := c.kem().UnmarshalBinaryPublicKey(decoded)
			if e != nil {
				t.Fatal(e)
			}
			m, _ := rng.bytes("encaps_m", 32)
			ct, k, e := c.kem().EncapsulateDeterministically(pub, m)
			if e != nil {
				t.Fatal(e)
			}
			equalHex(t, "ciphertext", ct, v.Outputs["ct"])
			equalHex(t, "shared key", k, v.Outputs["k"])
			dec, e := c.kem().Decapsulate(sk, ct)
			if e != nil || !bytes.Equal(dec, k) {
				t.Fatal("decapsulation failed", e)
			}
		})
	}
}
func TestDraft04SymmetricVectors(t *testing.T) {
	for _, file := range []string{"oquake-mlbuaskem1024", "cpaceoquake-x25519-mlbuaskem1024"} {
		var vf vectorFile
		loadJSON(t, "testdata/"+file+".json", &vf)
		for _, v := range vf.Vectors {
			t.Run(file+"/"+v.Name, func(t *testing.T) {
				suite := OQUAKE1024
				if file[0] == 'c' {
					suite = CPaceOQUAKEX25519MLKEM1024
				}
				c, _ := suite.config()
				rng := vectorRandom{t, v.Randomness}
				p, pub, sec := unhex(v.Inputs["PRS"]), unhex(v.Inputs["public_context"]), unhex(v.Inputs["secret_context"])
				encoded, e := EncodePublicContext(unhex(v.Inputs["sid"]), unhex(v.Inputs["U"]), unhex(v.Inputs["S"]))
				if e != nil {
					t.Fatal(e)
				}
				equalHex(t, "public context", encoded, v.Inputs["public_context"])
				i, m1, e := suite.start(p, pub, sec, rng)
				if e != nil {
					t.Fatal(e)
				}
				r, m2, e := suite.respond(p, pub, sec, m1, rng)
				if e != nil {
					t.Fatal(e)
				}
				if c.pointSize == 0 {
					equalHex(t, "message 1", m1, v.Messages["init_msg"])
					equalHex(t, "message 2", m2, v.Messages["resp_msg"])
					equalHex(t, "uniform key", i.oq.pk, v.Intermediate["oquake_upk"])
					kemKey, err := c.kem().Decapsulate(i.oq.sk, m2[:c.ctSize()])
					if err != nil {
						t.Fatal(err)
					}
					equalHex(t, "OQUAKE KEM key", kemKey, v.Intermediate["oquake_k"])
				} else {
					equalHex(t, "message 1", m1, v.Messages["msg1"])
					equalHex(t, "message 2", m2, v.Messages["msg2"])
					key1, th1, e := c.cpaceFinish(i.scalar, m2[2:34], m1[2:], m2[2:34], pub)
					if e != nil {
						t.Fatal(e)
					}
					equalHex(t, "CPace key", key1, v.Intermediate["cpace_ISK"])
					equalHex(t, "CPace transcript", th1, v.Intermediate["cpace_th"])
					equalHex(t, "uniform key", r.oq.pk, v.Intermediate["oquake_upk"])
					_, oqres, e := oquakeRespond(c, p, th1, key1, m2[34:], rng)
					if e != nil {
						t.Fatal(e)
					}
					equalHex(t, "OQUAKE key", oqres.Key[:], v.Intermediate["oquake_key"])
				}
				a, m3, e := i.Finish(m2)
				if e != nil {
					t.Fatal(e)
				}
				if c.pointSize != 0 {
					equalHex(t, "message 3", m3, v.Messages["msg3"])
				}
				if c.pointSize != 0 {
					kemKey, err := c.kem().Decapsulate(r.oq.sk, m3[:c.ctSize()])
					if err != nil {
						t.Fatal(err)
					}
					equalHex(t, "OQUAKE KEM key", kemKey, v.Intermediate["oquake_k"])
				}
				b, e := r.Finish(m3)
				if e != nil {
					t.Fatal(e)
				}
				equalHex(t, "initiator key", a.Key[:], v.Outputs["key"])
				equalHex(t, "responder key", b.Key[:], v.Outputs["key"])
				equalHex(t, "initiator transcript", a.TranscriptHash[:], v.Outputs["th"])
				equalHex(t, "responder transcript", b.TranscriptHash[:], v.Outputs["th"])
			})
		}
	}
}
func TestCPacePrimitiveVectors(t *testing.T) {
	// Mixed types at top level, so first select only the two implemented groups.
	var raw map[string]json.RawMessage
	loadJSON(t, "testdata/cpace.json", &raw)
	for name, suite := range map[string]Suite{"G_25519": CPaceOQUAKEX25519MLKEM1024, "G_NistP384": CPaceOQUAKEP384MLKEM1024} {
		t.Run(name, func(t *testing.T) {
			var v map[string]string
			if e := json.Unmarshal(raw[name], &v); e != nil {
				t.Fatal(e)
			}
			c, _ := suite.config()
			g, e := c.generator(unhex(v["PRS"]), unhex(v["sid"]), unhex(v["CI"]))
			if e != nil {
				t.Fatal(e)
			}
			equalHex(t, "generator", g, v["g"])
			ya, yb := unhex(v["ya"]), unhex(v["yb"])
			a, e := c.multiply(ya, g, false)
			if e != nil {
				t.Fatal(e)
			}
			equalHex(t, "Ya", a, v["Ya"])
			b, e := c.multiply(yb, g, false)
			if e != nil {
				t.Fatal(e)
			}
			equalHex(t, "Yb", b, v["Yb"])
			k, e := c.multiply(ya, b, true)
			if e != nil {
				t.Fatal(e)
			}
			equalHex(t, "shared point A", k, v["K"])
			k, e = c.multiply(yb, a, true)
			if e != nil {
				t.Fatal(e)
			}
			equalHex(t, "shared point B", k, v["K"])
			isk := c.hash(cat(lvcat(cat(c.dsi(), []byte("_ISK")), unhex(v["sid"]), k), lvcat(a, unhex(v["ADa"])), lvcat(b, unhex(v["ADb"]))))
			equalHex(t, "ISK with associated data", isk, v["ISK_IR"])
		})
	}
}

// Guard against importing newer editor-copy vectors while claiming draft-04.
// Every published expected message, key and transcript in our PQ-PAKE fixtures
// must occur verbatim in Appendix E of the locally pinned draft text.
func TestFixturesArePublishedDraft04Vectors(t *testing.T) {
	doc, e := os.ReadFile("spec/" + Revision + ".txt")
	if e != nil {
		t.Fatal(e)
	}
	var hexText strings.Builder
	for _, line := range strings.Split(string(doc), "\n") {
		s := strings.TrimSpace(line)
		if _, suffix, ok := strings.Cut(s, ": "); ok {
			s = suffix
		}
		if s == "" {
			continue
		}
		if _, e := hex.DecodeString(s); e == nil {
			hexText.WriteString(s)
		}
	}
	for _, file := range []string{"oquake-mlbuaskem1024", "cpaceoquake-x25519-mlbuaskem1024"} {
		var vf vectorFile
		loadJSON(t, "testdata/"+file+".json", &vf)
		for _, v := range vf.Vectors {
			for _, fields := range []map[string]string{v.Inputs, v.Messages, v.Outputs, v.Intermediate} {
				for name, value := range fields {
					if value != "" && !strings.Contains(hexText.String(), value) {
						t.Errorf("%s/%s is absent from published draft", file, name)
					}
				}
			}
		}
	}
	var vs []vector
	loadJSON(t, "testdata/ml-bua-skem.json", &vs)
	for _, v := range vs {
		for name, value := range v.Outputs {
			if !strings.Contains(hexText.String(), value) {
				t.Errorf("%s/%s is absent from draft", v.Name, name)
			}
		}
	}
}
