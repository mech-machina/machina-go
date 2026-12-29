package x402_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"

	"github.com/mech-machina/machina-go/x402"
)

// --- CanopyExactScheme ---
//
// There's no third-party test vector for a Machina-native scheme (unlike EIP-3009, which is a
// deployed standard), so correctness here means round-tripping through the actual production
// code (SignCanopyTransfer -> Verify), plus the specific rejections a payment scheme cannot get
// wrong: bad signature, expired window, wrong asset, underpayment, replay.

func TestCanopyExactScheme_ValidAuthorization_Verifies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	reqs := x402.PaymentRequirements{
		Scheme: "exact", Network: x402.CanopyNetworkExact,
		PayTo: "conduit1recipient", Asset: "uconduit", MaxAmountRequired: "1000",
	}
	auth, err := x402.SignCanopyTransfer(priv, reqs.PayTo, "1000", reqs.Asset, time.Minute, [16]byte{1})
	if err != nil {
		t.Fatalf("SignCanopyTransfer: %v", err)
	}
	payload := canopyPayload(t, auth)

	result, err := (x402.CanopyExactScheme{}).Verify(payload, reqs)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !result.IsValid {
		t.Fatalf("IsValid = false, want true; reason=%s", result.InvalidReason)
	}
	if result.Payer == "" {
		t.Fatal("Payer not populated on a valid result")
	}
	_ = pub
}

func TestCanopyExactScheme_TamperedPayTo_SignatureFails(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	reqs := x402.PaymentRequirements{Scheme: "exact", Network: x402.CanopyNetworkExact, PayTo: "conduit1recipient", Asset: "uconduit", MaxAmountRequired: "1000"}
	auth, _ := x402.SignCanopyTransfer(priv, "conduit1recipient", "1000", reqs.Asset, time.Minute, [16]byte{2})
	payload := canopyPayload(t, auth)

	// The signature was made for a different PayTo — verifying against the requirements'
	// PayTo must fail, since signingBytes binds PayTo into what was signed.
	tampered := reqs
	tampered.PayTo = "conduit1attacker"
	result, err := (x402.CanopyExactScheme{}).Verify(payload, tampered)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.IsValid {
		t.Fatal("IsValid = true for an authorization signed for a different PayTo")
	}
}

func TestCanopyExactScheme_Expired_Rejected(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	reqs := x402.PaymentRequirements{Scheme: "exact", Network: x402.CanopyNetworkExact, PayTo: "conduit1recipient", Asset: "uconduit", MaxAmountRequired: "1000"}
	auth, _ := x402.SignCanopyTransfer(priv, reqs.PayTo, "1000", reqs.Asset, -time.Minute, [16]byte{3}) // already expired
	payload := canopyPayload(t, auth)

	result, err := (x402.CanopyExactScheme{}).Verify(payload, reqs)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.IsValid {
		t.Fatal("IsValid = true for an expired authorization")
	}
}

func TestCanopyExactScheme_Underpayment_Rejected(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	reqs := x402.PaymentRequirements{Scheme: "exact", Network: x402.CanopyNetworkExact, PayTo: "conduit1recipient", Asset: "uconduit", MaxAmountRequired: "1000"}
	auth, _ := x402.SignCanopyTransfer(priv, reqs.PayTo, "999", reqs.Asset, time.Minute, [16]byte{4})
	payload := canopyPayload(t, auth)

	result, err := (x402.CanopyExactScheme{}).Verify(payload, reqs)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.IsValid {
		t.Fatal("IsValid = true for an amount below MaxAmountRequired")
	}
}

func TestCanopyExactScheme_ReplayedNonce_Rejected(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	reqs := x402.PaymentRequirements{Scheme: "exact", Network: x402.CanopyNetworkExact, PayTo: "conduit1recipient", Asset: "uconduit", MaxAmountRequired: "1000"}
	nonce := [16]byte{5}
	auth, _ := x402.SignCanopyTransfer(priv, reqs.PayTo, "1000", reqs.Asset, time.Minute, nonce)
	payload := canopyPayload(t, auth)

	scheme := x402.CanopyExactScheme{SeenNonce: func(n [16]byte) (bool, error) { return n == nonce, nil }}
	result, err := scheme.Verify(payload, reqs)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.IsValid {
		t.Fatal("IsValid = true for a nonce the SeenNonce callback reports as already used")
	}
}

func canopyPayload(t *testing.T, auth *x402.CanopyTransferAuthorization) x402.PaymentPayload {
	t.Helper()
	raw, err := json.Marshal(auth)
	if err != nil {
		t.Fatalf("marshal authorization: %v", err)
	}
	return x402.PaymentPayload{X402Version: 1, Scheme: "exact", Network: x402.CanopyNetworkExact, Payload: raw}
}

// --- EVMExactScheme ---
//
// EIP-712/EIP-3009 hashing is reimplemented independently here (not by calling into
// scheme_evm_exact.go's unexported helpers) so the test is an actual cross-check: if
// production's domain/struct hashing and this test's ever disagree, Verify fails, catching a
// hashing bug rather than just confirming "the code agrees with itself."

func TestEVMExactScheme_ValidAuthorization_Verifies(t *testing.T) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	from := evmAddress(priv.PubKey())

	scheme := x402.EVMExactScheme{
		ChainID: big.NewInt(8453), TokenName: "USD Coin", TokenVersion: "2",
		VerifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
	}
	reqs := x402.PaymentRequirements{
		Scheme: "exact", Network: "eip155:8453",
		PayTo: testAddress(0xaa), MaxAmountRequired: "1000",
	}
	auth := x402.EVMTransferAuthorization{
		From: from, To: reqs.PayTo, Value: "1000",
		ValidAfter: "0", ValidBefore: "99999999999",
		Nonce: "0x" + hex.EncodeToString(make([]byte, 32)),
	}
	sign(t, scheme, &auth, priv)
	payload := evmPayload(t, auth)

	result, err := scheme.Verify(payload, reqs)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !result.IsValid {
		t.Fatalf("IsValid = false, want true; reason=%s", result.InvalidReason)
	}
	if result.Payer != from {
		t.Fatalf("Payer = %s, want %s", result.Payer, from)
	}
}

func TestEVMExactScheme_WrongChainID_Rejected(t *testing.T) {
	priv, _ := secp256k1.GeneratePrivateKey()
	from := evmAddress(priv.PubKey())

	signingScheme := x402.EVMExactScheme{
		ChainID: big.NewInt(8453), TokenName: "USD Coin", TokenVersion: "2",
		VerifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
	}
	reqs := x402.PaymentRequirements{PayTo: testAddress(0xaa), MaxAmountRequired: "1000"}
	auth := x402.EVMTransferAuthorization{
		From: from, To: reqs.PayTo, Value: "1000",
		ValidAfter: "0", ValidBefore: "99999999999",
		Nonce: "0x" + hex.EncodeToString(make([]byte, 32)),
	}
	sign(t, signingScheme, &auth, priv)
	payload := evmPayload(t, auth)

	// Verifying against a DIFFERENT chain ID must fail: the domain separator (and therefore the
	// digest the signature covers) differs per chain, so this is a distinct signing context —
	// a signature valid on Base must not verify as valid on mainnet.
	wrongChain := signingScheme
	wrongChain.ChainID = big.NewInt(1)
	result, err := wrongChain.Verify(payload, reqs)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.IsValid {
		t.Fatal("IsValid = true when verified against the wrong chain ID's domain separator")
	}
}

func TestEVMExactScheme_WrongRecipient_Rejected(t *testing.T) {
	priv, _ := secp256k1.GeneratePrivateKey()
	from := evmAddress(priv.PubKey())
	scheme := x402.EVMExactScheme{ChainID: big.NewInt(8453), TokenName: "USD Coin", TokenVersion: "2", VerifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}
	auth := x402.EVMTransferAuthorization{
		From: from, To: testAddress(0xaa), Value: "1000",
		ValidAfter: "0", ValidBefore: "99999999999", Nonce: "0x" + hex.EncodeToString(make([]byte, 32)),
	}
	sign(t, scheme, &auth, priv)
	payload := evmPayload(t, auth)

	reqs := x402.PaymentRequirements{PayTo: testAddress(0xbb), MaxAmountRequired: "1000"} // different PayTo
	result, err := scheme.Verify(payload, reqs)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.IsValid {
		t.Fatal("IsValid = true when the authorization's To does not match the required PayTo")
	}
}

// sign computes the EIP-712 digest independently (see keccak256/domainSeparator/structHash below)
// and produces an Ethereum-convention signature (r||s||v, v in {27,28}) over it.
func sign(t *testing.T, s x402.EVMExactScheme, a *x402.EVMTransferAuthorization, priv *secp256k1.PrivateKey) {
	t.Helper()
	digest := digest(t, s, *a)
	compact := ecdsa.SignCompact(priv, digest, false)
	recoveryID := compact[0] - 27 // dcrd header byte: 27 + recoveryID for an uncompressed key
	sig := append(append([]byte{}, compact[1:]...), 27+recoveryID)
	a.Signature = "0x" + hex.EncodeToString(sig)
}

func evmPayload(t *testing.T, auth x402.EVMTransferAuthorization) x402.PaymentPayload {
	t.Helper()
	raw, err := json.Marshal(auth)
	if err != nil {
		t.Fatalf("marshal authorization: %v", err)
	}
	return x402.PaymentPayload{X402Version: 1, Scheme: "exact", Network: "eip155:8453", Payload: raw}
}

// testAddress builds a syntactically valid (20-byte) 0x-prefixed address from a single byte, for
// use as an arbitrary recipient/attacker address in tests that don't care about the address's
// provenance, only that it's a distinct, correctly-shaped value.
func testAddress(b byte) string {
	addr := make([]byte, 20)
	addr[19] = b
	return "0x" + hex.EncodeToString(addr)
}

func evmAddress(pub *secp256k1.PublicKey) string {
	uncompressed := pub.SerializeUncompressed() // 0x04 || X(32) || Y(32)
	return "0x" + hex.EncodeToString(keccak256(uncompressed[1:])[12:])
}

func keccak256(data ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

func leftPad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// digest independently reimplements EIP-712's typed-data hash for TransferWithAuthorization —
// see the package comment above for why this duplication is intentional here.
func digest(t *testing.T, s x402.EVMExactScheme, a x402.EVMTransferAuthorization) []byte {
	t.Helper()
	value, ok := new(big.Int).SetString(a.Value, 10)
	if !ok {
		t.Fatalf("bad value %q", a.Value)
	}
	validAfter, _ := new(big.Int).SetString(a.ValidAfter, 10)
	validBefore, _ := new(big.Int).SetString(a.ValidBefore, 10)
	nonce, err := hex.DecodeString(a.Nonce[2:])
	if err != nil {
		t.Fatalf("bad nonce: %v", err)
	}
	from, err := hex.DecodeString(a.From[2:])
	if err != nil {
		t.Fatalf("bad from: %v", err)
	}
	to, err := hex.DecodeString(a.To[2:])
	if err != nil {
		t.Fatalf("bad to: %v", err)
	}
	contract, err := hex.DecodeString(s.VerifyingContract[2:])
	if err != nil {
		t.Fatalf("bad verifying contract: %v", err)
	}

	domainTypeHash := keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	transferTypeHash := keccak256([]byte("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"))

	domainSeparator := keccak256(
		domainTypeHash,
		keccak256([]byte(s.TokenName)),
		keccak256([]byte(s.TokenVersion)),
		leftPad32(s.ChainID.Bytes()),
		leftPad32(contract),
	)
	structHash := keccak256(
		transferTypeHash,
		leftPad32(from),
		leftPad32(to),
		leftPad32(value.Bytes()),
		leftPad32(validAfter.Bytes()),
		leftPad32(validBefore.Bytes()),
		nonce,
	)
	return keccak256([]byte{0x19, 0x01}, domainSeparator, structHash)
}
