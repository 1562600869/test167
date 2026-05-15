package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	aesKeySize = 32
	nonceSize  = 12
)

type KeyStore struct {
	sync.RWMutex
	keys map[string]*KeyInfo
}

type KeyInfo struct {
	KeyID      string    `json:"key_id"`
	Type       string    `json:"type"`
	PublicKey  string    `json:"public_key"`
	PrivateKey []byte    `json:"private_key"`
	CreatedAt  time.Time `json:"created_at"`
}

type GenerateRSARequest struct {
	Bits int `json:"bits"`
}

type GenerateECDSARequest struct {
	Curve string `json:"curve"`
}

type SignRequest struct {
	KeyID   string `json:"key_id"`
	Message string `json:"message"`
}

type VerifyRequest struct {
	Message   string `json:"message"`
	Signature string `json:"signature"`
	PublicKey string `json:"public_key"`
	KeyType   string `json:"key_type"`
	KeyID     string `json:"key_id"`
}

type HashRequest struct {
	Algorithm string `json:"algorithm"`
	Message   string `json:"message"`
}

type CertParseRequest struct {
	CertPEM string `json:"cert_pem"`
}

var keyStore = &KeyStore{
	keys: make(map[string]*KeyInfo),
}

var aesKey []byte

func init() {
	aesKey = make([]byte, aesKeySize)
	rand.Read(aesKey)
}

func generateKeyID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func encryptPrivateKey(privateKey []byte) ([]byte, error) {
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	ciphertext := gcm.Seal(nonce, nonce, privateKey, nil)
	return ciphertext, nil
}

func decryptPrivateKey(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < nonceSize {
		return nil, errors.New("invalid ciphertext")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := ciphertext[:nonceSize]
	ciphertext = ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func generateRSAKeyPair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req GenerateRSARequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if req.Bits == 0 {
		req.Bits = 2048
	}
	if req.Bits != 2048 && req.Bits != 4096 {
		http.Error(w, "Invalid bits, must be 2048 or 4096", http.StatusBadRequest)
		return
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, req.Bits)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyDER,
	})
	privateKeyDER := x509.MarshalPKCS1PrivateKey(privateKey)
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyDER,
	})
	encryptedPrivateKey, err := encryptPrivateKey(privateKeyPEM)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	keyID := generateKeyID()
	keyStore.Lock()
	keyStore.keys[keyID] = &KeyInfo{
		KeyID:      keyID,
		Type:       "RSA",
		PublicKey:  string(publicKeyPEM),
		PrivateKey: encryptedPrivateKey,
		CreatedAt:  time.Now(),
	}
	keyStore.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"key_id":      keyID,
		"public_key":  string(publicKeyPEM),
		"private_key": string(privateKeyPEM),
	})
}

func generateECDSAKeyPair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req GenerateECDSARequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	var curve elliptic.Curve
	switch req.Curve {
	case "P-256", "":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	default:
		http.Error(w, "Invalid curve, must be P-256 or P-384", http.StatusBadRequest)
		return
	}
	privateKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyDER,
	})
	privateKeyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: privateKeyDER,
	})
	encryptedPrivateKey, err := encryptPrivateKey(privateKeyPEM)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	keyID := generateKeyID()
	keyStore.Lock()
	keyStore.keys[keyID] = &KeyInfo{
		KeyID:      keyID,
		Type:       "ECDSA",
		PublicKey:  string(publicKeyPEM),
		PrivateKey: encryptedPrivateKey,
		CreatedAt:  time.Now(),
	}
	keyStore.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"key_id":      keyID,
		"public_key":  string(publicKeyPEM),
		"private_key": string(privateKeyPEM),
	})
}

func listKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	keyStore.RLock()
	defer keyStore.RUnlock()
	var keys []map[string]string
	for _, key := range keyStore.keys {
		keys = append(keys, map[string]string{
			"key_id":     key.KeyID,
			"type":       key.Type,
			"public_key": key.PublicKey,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(keys)
}

func signMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req SignRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	keyStore.RLock()
	keyInfo, ok := keyStore.keys[req.KeyID]
	keyStore.RUnlock()
	if !ok {
		http.Error(w, "Key not found", http.StatusNotFound)
		return
	}
	decryptedPrivateKey, err := decryptPrivateKey(keyInfo.PrivateKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	block, _ := pem.Decode(decryptedPrivateKey)
	if block == nil {
		http.Error(w, "Failed to parse private key PEM", http.StatusInternalServerError)
		return
	}
	hash := sha256.Sum256([]byte(req.Message))
	var signature []byte
	switch keyInfo.Type {
	case "RSA":
		privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		signature, err = rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hash[:], opts)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	case "ECDSA":
		privateKey, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		r, s, err := ecdsa.Sign(rand.Reader, privateKey, hash[:])
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		signature = append(r.Bytes(), s.Bytes()...)
	default:
		http.Error(w, "Unsupported key type", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"signature": base64.StdEncoding.EncodeToString(signature),
	})
}

func verifySignature(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req VerifyRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var pubKey crypto.PublicKey
	var useExternalKey bool
	if req.KeyID != "" {
		keyStore.RLock()
		keyInfo, ok := keyStore.keys[req.KeyID]
		keyStore.RUnlock()
		if !ok {
			http.Error(w, "Key not found", http.StatusNotFound)
			return
		}
		block, _ := pem.Decode([]byte(keyInfo.PublicKey))
		if block == nil {
			http.Error(w, "Failed to parse stored public key PEM", http.StatusInternalServerError)
			return
		}
		pubKey, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		useExternalKey = false
	} else {
		block, _ := pem.Decode([]byte(req.PublicKey))
		if block == nil {
			http.Error(w, "Failed to parse public key PEM", http.StatusBadRequest)
			return
		}
		pubKey, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		useExternalKey = true
	}
	signature, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	hash := sha256.Sum256([]byte(req.Message))
	var valid bool
	switch pubKey.(type) {
	case *rsa.PublicKey:
		rsaPubKey := pubKey.(*rsa.PublicKey)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		err = rsa.VerifyPSS(rsaPubKey, crypto.SHA256, hash[:], signature, opts)
		valid = err == nil
	case *ecdsa.PublicKey:
		ecdsaPubKey := pubKey.(*ecdsa.PublicKey)
		curveBits := ecdsaPubKey.Curve.Params().BitSize
		r := new(big.Int).SetBytes(signature[:curveBits/8])
		s := new(big.Int).SetBytes(signature[curveBits/8:])
		valid = ecdsa.Verify(ecdsaPubKey, hash[:], r, s)
	default:
		http.Error(w, "Unsupported public key type", http.StatusBadRequest)
		return
	}
	response := map[string]interface{}{
		"valid": valid,
	}
	if useExternalKey {
		response["note"] = "使用外部公钥"
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func calculateHash(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req HashRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var hash []byte
	switch req.Algorithm {
	case "SHA-256", "":
		h := sha256.Sum256([]byte(req.Message))
		hash = h[:]
	case "SHA-384":
		h := sha512.Sum384([]byte(req.Message))
		hash = h[:]
	case "SHA-512":
		h := sha512.Sum512([]byte(req.Message))
		hash = h[:]
	default:
		http.Error(w, "Invalid algorithm, must be SHA-256, SHA-384, or SHA-512", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"hex":    hex.EncodeToString(hash),
		"base64": base64.StdEncoding.EncodeToString(hash),
	})
}

func parseCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req CertParseRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	block, _ := pem.Decode([]byte(req.CertPEM))
	if block == nil {
		http.Error(w, "Failed to parse certificate PEM", http.StatusBadRequest)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyDER,
	})
	var pubKeyInfo map[string]interface{}
	switch pubKey := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		pubKeyInfo = map[string]interface{}{
			"type":  "RSA",
			"bits":  pubKey.N.BitLen(),
			"key":   string(publicKeyPEM),
		}
	case *ecdsa.PublicKey:
		pubKeyInfo = map[string]interface{}{
			"type":  "ECDSA",
			"curve": pubKey.Curve.Params().Name,
			"key":   string(publicKeyPEM),
		}
	default:
		pubKeyInfo = map[string]interface{}{
			"type": "Unknown",
			"key":  string(publicKeyPEM),
		}
	}
	result := map[string]interface{}{
		"subject":             nameToMap(cert.Subject),
		"issuer":              nameToMap(cert.Issuer),
		"not_before":          cert.NotBefore.Format(time.RFC3339),
		"not_after":           cert.NotAfter.Format(time.RFC3339),
		"serial_number":       cert.SerialNumber.String(),
		"signature_algorithm": cert.SignatureAlgorithm.String(),
		"public_key":          pubKeyInfo,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func nameToMap(name pkix.Name) map[string]string {
	return map[string]string{
		"common_name":         name.CommonName,
		"organization":        joinString(name.Organization),
		"organizational_unit": joinString(name.OrganizationalUnit),
		"locality":            joinString(name.Locality),
		"province":            joinString(name.Province),
		"country":             joinString(name.Country),
	}
}

func joinString(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func main() {
	http.HandleFunc("/keys/rsa", generateRSAKeyPair)
	http.HandleFunc("/keys/ecdsa", generateECDSAKeyPair)
	http.HandleFunc("/keys", listKeys)
	http.HandleFunc("/sign", signMessage)
	http.HandleFunc("/verify", verifySignature)
	http.HandleFunc("/hash", calculateHash)
	http.HandleFunc("/cert/parse", parseCert)
	fmt.Println("Server starting on :8080")
	http.ListenAndServe(":8080", nil)
}
