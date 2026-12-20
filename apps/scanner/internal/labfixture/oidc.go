package labfixture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"math/big"
)

// JSON Web Keys for oidc_config (docs/checks/oidc_config.md). Unlike the other
// kinds they are random at every call: RSA key generation cannot be seeded, and
// no manifest pins a key's value. The seed is the key's kid. A template holds a
// whole key object: {"keys": [{{secret:jwk_rsa:kid}}]}.
var oidcGenerators = map[string]func(kid string) string{
	"jwk_rsa":         func(s string) string { return rsaJWK(s, "sig", 2048, "") },
	"jwk_rsa_private": func(s string) string { return rsaJWK(s, "sig", 2048, "real") },
	// a "d" that does not belong to the key: not a private key
	"jwk_rsa_false_d":   func(s string) string { return rsaJWK(s, "sig", 2048, "false") },
	"jwk_rsa_short":     func(s string) string { return rsaJWK(s, "sig", 1024, "") },
	"jwk_rsa_short_enc": func(s string) string { return rsaJWK(s, "enc", 1024, "") },
	"jwk_ec_private":    ecPrivateJWK,
	"jwk_oct":           octJWK,
}

func jwkJSON(m map[string]string) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func rsaJWK(kid, use string, bits int, d string) string {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	alg := "RS256"
	if use == "enc" {
		alg = "RSA-OAEP"
	}
	m := map[string]string{"kty": "RSA", "use": use, "alg": alg, "kid": kid, "n": b64url(key.N.Bytes()), "e": b64url(big.NewInt(int64(key.E)).Bytes())}
	switch d {
	case "real":
		m["d"] = b64url(key.D.Bytes())
	case "false":
		other, err := rand.Int(rand.Reader, key.N)
		if err != nil {
			panic(err)
		}
		m["d"] = b64url(other.Bytes())
	}
	return jwkJSON(m)
}

func ecPrivateJWK(kid string) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	pub, err := key.PublicKey.ECDH()
	if err != nil {
		panic(err)
	}
	priv, err := key.ECDH()
	if err != nil {
		panic(err)
	}
	p := pub.Bytes() // 4 || X || Y
	return jwkJSON(map[string]string{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
		"x": b64url(p[1:33]), "y": b64url(p[33:]), "d": b64url(priv.Bytes())})
}

func octJWK(kid string) string {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return jwkJSON(map[string]string{"kty": "oct", "use": "sig", "alg": "HS256", "kid": kid, "k": b64url(k)})
}
