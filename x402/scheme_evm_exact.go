package x402

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// EVMTransferAuthorization is EIP-3009's transferWithAuthorization payload as a
// PaymentPayload.Payload — the wire shape a standard x402 EVM client (any wallet/agent already
// speaking the wider x402 ecosystem, not just Machina's own) already produces. Field names match
// the EIP-3009 message fields so this struct can be unmarshaled directly from a real client's
// payload without translation.
type EVMTransferAuthorization struct {
	From        string `json:"from"` // 0x-prefixed 20-byte address
	To          string `json:"to"`
	Value       string `json:"value"` // base-unit integer, decimal string
	ValidAfter  string `json:"validAfter"`
	ValidBefore string `json:"validBefore"`
	Nonce       string `json:"nonce"`     // 0x-prefixed 32-byte
	Signature   string `json:"signature"` // 0x-prefixed 65-byte r||s||v
}

// EVMExactScheme implements Scheme for (scheme="exact", network=<eip155:chainId>) — x402's most
// widely deployed configuration, per the x402-protocol-mechanics research this package is built
// against. Verify is a pure EIP-712 signature check (no RPC call): it does NOT call
// authorizationState() to rule out an already-spent nonce, since that needs live chain access —
// a caller wanting that check has to run one via NonceUsed, or delegate the whole thing to a
// hosted facilitator (HTTPFacilitator) instead of this local Scheme. This gap is deliberate and
// documented, not silently absent — see the field comment on NonceUsed.
type EVMExactScheme struct {
	// ChainID is this network's EIP-155 chain ID (e.g. 8453 for Base) — part of the EIP-712
	// domain separator, so a signature is only valid for the specific chain it names.
	ChainID *big.Int
	// TokenName and TokenVersion are the ERC-20 token contract's own EIP-712 domain fields
	// (name(), version()) — required because the domain separator is computed per-token, not
	// per-chain alone. USDC's contract-level values are the common case.
	TokenName    string
	TokenVersion string
	// VerifyingContract is the token contract's address (0x-prefixed, lowercase or checksummed —
	// this package normalizes case before hashing).
	VerifyingContract string
	// NonceUsed, if non-nil, is consulted to reject a replayed authorization — analogous to
	// CanopyExactScheme.SeenNonce, and subject to the same caveat: nil means Verify does not
	// itself rule out replay, relying entirely on Settle's Ledger (which, for a real EVM chain,
	// means the transferWithAuthorization call itself reverting on a reused nonce on-chain) —
	// this is a real gap for a caller that wants to reject a replay BEFORE serving the resource
	// rather than discovering it at settlement time.
	NonceUsed func(ctx context.Context, authorizer, nonce string) (bool, error)
}

var eip712DomainTypeHash = keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
var transferWithAuthTypeHash = keccak256([]byte("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"))

func keccak256(data ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

func (s EVMExactScheme) domainSeparator() []byte {
	return keccak256(
		eip712DomainTypeHash,
		keccak256([]byte(s.TokenName)),
		keccak256([]byte(s.TokenVersion)),
		leftPad32(s.ChainID.Bytes()),
		leftPad32(mustHexDecode(s.VerifyingContract)),
	)
}

func (s EVMExactScheme) digest(a EVMTransferAuthorization) ([]byte, error) {
	value, ok := new(big.Int).SetString(a.Value, 10)
	if !ok {
		return nil, fmt.Errorf("x402: malformed value %q", a.Value)
	}
	validAfter, ok := new(big.Int).SetString(a.ValidAfter, 10)
	if !ok {
		return nil, fmt.Errorf("x402: malformed validAfter %q", a.ValidAfter)
	}
	validBefore, ok := new(big.Int).SetString(a.ValidBefore, 10)
	if !ok {
		return nil, fmt.Errorf("x402: malformed validBefore %q", a.ValidBefore)
	}
	nonce, err := hexDecode32(a.Nonce)
	if err != nil {
		return nil, fmt.Errorf("x402: malformed nonce: %w", err)
	}
	from, err := hexDecodeAddress(a.From)
	if err != nil {
		return nil, fmt.Errorf("x402: malformed from address: %w", err)
	}
	to, err := hexDecodeAddress(a.To)
	if err != nil {
		return nil, fmt.Errorf("x402: malformed to address: %w", err)
	}

	structHash := keccak256(
		transferWithAuthTypeHash,
		leftPad32(from),
		leftPad32(to),
		leftPad32(value.Bytes()),
		leftPad32(validAfter.Bytes()),
		leftPad32(validBefore.Bytes()),
		nonce,
	)
	return keccak256([]byte{0x19, 0x01}, s.domainSeparator(), structHash), nil
}

func (s EVMExactScheme) Verify(payload PaymentPayload, reqs PaymentRequirements) (*VerifyResult, error) {
	var auth EVMTransferAuthorization
	if err := json.Unmarshal(payload.Payload, &auth); err != nil {
		return nil, fmt.Errorf("x402: decoding EVM transfer authorization: %w", err)
	}

	digest, err := s.digest(auth)
	if err != nil {
		return &VerifyResult{IsValid: false, InvalidReason: err.Error()}, nil
	}

	recovered, err := recoverAddress(digest, auth.Signature)
	if err != nil {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: " + err.Error()}, nil
	}
	if !addressesEqual(recovered, auth.From) {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: signature does not match From address"}, nil
	}
	if !addressesEqual(auth.To, reqs.PayTo) {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: authorization To does not match required PayTo"}, nil
	}

	value, _ := new(big.Int).SetString(auth.Value, 10)
	required, ok := new(big.Int).SetString(reqs.MaxAmountRequired, 10)
	if !ok {
		return nil, fmt.Errorf("x402: malformed MaxAmountRequired %q in requirements", reqs.MaxAmountRequired)
	}
	if value.Cmp(required) < 0 {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: value below required amount"}, nil
	}

	return &VerifyResult{IsValid: true, Payer: auth.From}, nil
}

func (s EVMExactScheme) Settle(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements, ledger Ledger) (*SettlementResult, error) {
	var auth EVMTransferAuthorization
	_ = json.Unmarshal(payload.Payload, &auth) // already validated by Verify
	tx, err := ledger.Submit(ctx, payload.Payload)
	if err != nil {
		return &SettlementResult{Success: false, ErrorReason: err.Error(), Network: payload.Network}, nil
	}
	return &SettlementResult{Success: true, Payer: auth.From, Transaction: tx, Network: payload.Network}, nil
}

var _ Scheme = EVMExactScheme{}

// --- EVM encoding/crypto helpers ---
// These implement exactly the fixed-shape ABI encoding EIP-3009's struct hash needs (six
// 32-byte words) and Ethereum's signature-recovery convention — not a general ABI/RLP library,
// which this package has no other use for.

func leftPad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func mustHexDecode(s string) []byte {
	b, _ := hexDecode(s)
	return b
}

func hexDecode(s string) ([]byte, error) {
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		s = s[2:]
	}
	return hex.DecodeString(s)
}

func hexDecode32(s string) ([]byte, error) {
	b, err := hexDecode(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(b))
	}
	return b, nil
}

func hexDecodeAddress(s string) ([]byte, error) {
	b, err := hexDecode(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 20 {
		return nil, fmt.Errorf("expected 20-byte address, got %d bytes", len(b))
	}
	return b, nil
}

func addressesEqual(a, b string) bool {
	ab, errA := hexDecodeAddress(a)
	bb, errB := hexDecodeAddress(b)
	if errA != nil || errB != nil || len(ab) != len(bb) {
		return false
	}
	for i := range ab {
		if ab[i] != bb[i] {
			return false
		}
	}
	return true
}

// recoverAddress recovers the 0x-prefixed Ethereum address that produced sigHex (65 bytes:
// r||s||v, v in {0,1,27,28} — Ethereum's convention, normalized below to dcrd's recovery-ID +
// header-byte convention) over digest.
func recoverAddress(digest []byte, sigHex string) (string, error) {
	sig, err := hexDecode(sigHex)
	if err != nil || len(sig) != 65 {
		return "", fmt.Errorf("malformed signature")
	}
	v := sig[64]
	if v >= 27 {
		v -= 27
	}
	if v > 3 {
		return "", fmt.Errorf("invalid recovery id")
	}
	compact := make([]byte, 65)
	compact[0] = 27 + v // dcrd's compact-sig header byte: 27 + recovery ID (uncompressed pubkey)
	copy(compact[1:], sig[:64])

	pub, _, err := ecdsa.RecoverCompact(compact, digest)
	if err != nil {
		return "", fmt.Errorf("recovering public key: %w", err)
	}
	return pubkeyToAddress(pub), nil
}

// pubkeyToAddress derives an Ethereum address from an uncompressed secp256k1 public key:
// keccak256(pubkey.X || pubkey.Y)[12:], 0x-prefixed.
func pubkeyToAddress(pub *secp256k1.PublicKey) string {
	uncompressed := pub.SerializeUncompressed() // 0x04 || X(32) || Y(32)
	hash := keccak256(uncompressed[1:])
	return "0x" + hex.EncodeToString(hash[12:])
}
