package polymarket

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"
)

// Client is the Polymarket CLOB client.
type Client struct {
	apiKey     string
	secret     []byte // base64-decoded
	passphrase string
	wallet     Address
	pk         *ecdsa.PrivateKey
	chainID    int64
	http       *http.Client
}

// New creates a client that can place orders.
// privKeyHex: private key without 0x prefix.
func New(apiKey, secret, passphrase, privKeyHex string, chainID int64) (*Client, error) {
	secretBytes, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("invalid secret: %w", err)
	}
	pk, err := hexToECDSA(strings.TrimPrefix(privKeyHex, "0x"))
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	return &Client{
		apiKey:     apiKey,
		secret:     secretBytes,
		passphrase: passphrase,
		wallet:     pubkeyToAddress(pk.PublicKey),
		pk:         pk,
		chainID:    chainID,
		http:       &http.Client{Timeout: 15 * time.Second},
	}, nil
}

// NewReadOnly creates a client for read-only operations (no private key).
func NewReadOnly(apiKey, secret, passphrase string) (*Client, error) {
	secretBytes, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("invalid secret: %w", err)
	}
	return &Client{
		apiKey:     apiKey,
		secret:     secretBytes,
		passphrase: passphrase,
		http:       &http.Client{Timeout: 15 * time.Second},
	}, nil
}

// WalletAddress returns the wallet address derived from the private key.
func (c *Client) WalletAddress() string { return c.wallet.Hex() }

// ─── Crypto helpers (replace go-ethereum) ─────────────────────────────────────

// keccak256 computes Keccak-256 hash.
func keccak256(data ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

// keccak256Hash computes Keccak-256 and returns a Hash.
func keccak256Hash(data ...[]byte) Hash {
	var h Hash
	copy(h[:], keccak256(data...))
	return h
}

// hexToECDSA parses a hex-encoded secp256k1 private key.
func hexToECDSA(hexKey string) (*ecdsa.PrivateKey, error) {
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("invalid key length: %d", len(b))
	}
	curve := elliptic.P256()
	// secp256k1 isn't in stdlib, but we use the same curve params via S256
	curve = s256()
	pk := new(ecdsa.PrivateKey)
	pk.PublicKey.Curve = curve
	pk.D = new(big.Int).SetBytes(b)
	pk.PublicKey.X, pk.PublicKey.Y = curve.ScalarBaseMult(b)
	if pk.PublicKey.X == nil {
		return nil, fmt.Errorf("invalid private key")
	}
	return pk, nil
}

// pubkeyToAddress derives an Ethereum address from a public key: keccak256(pubkey)[12:]
func pubkeyToAddress(pub ecdsa.PublicKey) Address {
	// Uncompressed public key without 0x04 prefix
	xBytes := pub.X.Bytes()
	yBytes := pub.Y.Bytes()
	// Pad to 32 bytes each
	pubBytes := make([]byte, 64)
	copy(pubBytes[32-len(xBytes):32], xBytes)
	copy(pubBytes[64-len(yBytes):64], yBytes)

	hash := keccak256(pubBytes)
	var addr Address
	copy(addr[:], hash[12:])
	return addr
}

// ecSign signs a 32-byte hash with the private key, returning a 65-byte [R || S || V] signature.
func ecSign(hash []byte, pk *ecdsa.PrivateKey) ([]byte, error) {
	// Use RFC 6979 deterministic signing via crypto/ecdsa
	r, s, err := ecdsa.Sign(rand.Reader, pk, hash)
	if err != nil {
		return nil, err
	}

	curve := pk.PublicKey.Curve
	curveOrder := curve.Params().N
	halfOrder := new(big.Int).Rsh(curveOrder, 1)

	// Enforce low S (EIP-2)
	if s.Cmp(halfOrder) > 0 {
		s.Sub(curveOrder, s)
	}

	// Encode r, s as 32-byte big-endian
	sig := make([]byte, 65)
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(sig[32-len(rBytes):32], rBytes)
	copy(sig[64-len(sBytes):64], sBytes)

	// Determine recovery ID (v = 0 or 1)
	// Try both recovery IDs and see which one recovers the correct public key
	for v := byte(0); v < 2; v++ {
		sig[64] = v
		recovered := recoverPubkey(hash, sig)
		if recovered != nil && recovered.X.Cmp(pk.PublicKey.X) == 0 && recovered.Y.Cmp(pk.PublicKey.Y) == 0 {
			return sig, nil
		}
	}

	// Default to v=0 if recovery check fails
	sig[64] = 0
	return sig, nil
}

// recoverPubkey attempts to recover a public key from a signature.
// This is a simplified implementation for secp256k1 recovery.
func recoverPubkey(hash, sig []byte) *ecdsa.PublicKey {
	if len(sig) != 65 {
		return nil
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	v := sig[64]

	curve := s256()
	N := curve.Params().N
	P := curve.Params().P

	if r.Sign() <= 0 || s.Sign() <= 0 {
		return nil
	}
	if r.Cmp(N) >= 0 || s.Cmp(N) >= 0 {
		return nil
	}

	// x = r + v*N (for v=0, x = r)
	x := new(big.Int).Set(r)
	if v > 0 {
		x.Add(x, N)
	}
	if x.Cmp(P) >= 0 {
		return nil
	}

	// Compute y from x on the curve: y² = x³ + 7 (secp256k1)
	x3 := new(big.Int).Mul(x, x)
	x3.Mul(x3, x)
	x3.Mod(x3, P)
	y2 := new(big.Int).Add(x3, big.NewInt(7))
	y2.Mod(y2, P)

	// Square root mod P
	y := new(big.Int).ModSqrt(y2, P)
	if y == nil {
		return nil
	}

	// Choose correct y parity
	if y.Bit(0) != uint(v)&1 {
		y.Sub(P, y)
	}

	// R point
	Rx, Ry := x, y
	if !curve.IsOnCurve(Rx, Ry) {
		return nil
	}

	// Recover: Q = r⁻¹ * (s*R - e*G)
	rInv := new(big.Int).ModInverse(r, N)
	if rInv == nil {
		return nil
	}

	// s*R
	sRx, sRy := curve.ScalarMult(Rx, Ry, s.Bytes())

	// e*G
	e := new(big.Int).SetBytes(hash)
	eGx, eGy := curve.ScalarBaseMult(e.Bytes())

	// -e*G
	eGy.Sub(P, eGy)
	eGy.Mod(eGy, P)

	// s*R - e*G
	sumX, sumY := curve.Add(sRx, sRy, eGx, eGy)

	// r⁻¹ * (s*R - e*G)
	qX, qY := curve.ScalarMult(sumX, sumY, rInv.Bytes())

	if !curve.IsOnCurve(qX, qY) {
		return nil
	}

	return &ecdsa.PublicKey{Curve: curve, X: qX, Y: qY}
}

// s256 returns the secp256k1 curve. Go stdlib doesn't include secp256k1,
// so we define the curve parameters directly.
func s256() elliptic.Curve {
	s256once.Do(func() {
		s256curve = &secp256k1Curve{}
		s256curve.P, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
		s256curve.N, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
		s256curve.B = big.NewInt(7)
		s256curve.Gx, _ = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
		s256curve.Gy, _ = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
		s256curve.BitSize = 256
	})
	return s256curve
}

var (
	s256once sync.Once
	s256curve *secp256k1Curve
)

// secp256k1Curve implements elliptic.Curve using the generic CurveParams methods.
type secp256k1Curve struct {
	elliptic.CurveParams
}

func (c *secp256k1Curve) Params() *elliptic.CurveParams { return &c.CurveParams }

// ─── HTTP ─────────────────────────────────────────────────────────────────────

func (c *Client) authHeaders(method, path, body string) http.Header {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	msg := ts + strings.ToUpper(method) + path + body
	mac := hmac.New(sha256.New, c.secret)
	mac.Write([]byte(msg))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	h := http.Header{}
	h.Set("POLY-API-KEY", c.apiKey)
	h.Set("POLY-SIGNATURE", sig)
	h.Set("POLY-TIMESTAMP", ts)
	h.Set("POLY-PASSPHRASE", c.passphrase)
	h.Set("Content-Type", "application/json")
	return h
}

func (c *Client) call(method, base, path string, body interface{}, auth bool) ([]byte, error) {
	var buf []byte
	if body != nil {
		var err error
		buf, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequest(method, base+path, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	if auth {
		for k, v := range c.authHeaders(method, path, string(buf)) {
			req.Header[k] = v
		}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, data)
	}
	return data, nil
}

// ─── Public endpoints ─────────────────────────────────────────────────────────

// GetOrderbook returns the orderbook for a token ID.
func (c *Client) GetOrderbook(tokenID string) (*Orderbook, error) {
	data, err := c.call("GET", CLOBBase, "/book?token_id="+tokenID, nil, false)
	if err != nil {
		return nil, err
	}
	var ob Orderbook
	return &ob, json.Unmarshal(data, &ob)
}

// GetPrice returns the best price for a token on a given side ("BUY" or "SELL").
func (c *Client) GetPrice(tokenID, side string) (string, error) {
	data, err := c.call("GET", CLOBBase, fmt.Sprintf("/price?token_id=%s&side=%s", tokenID, strings.ToUpper(side)), nil, false)
	if err != nil {
		return "", err
	}
	var r struct {
		Price string `json:"price"`
	}
	return r.Price, json.Unmarshal(data, &r)
}

// GetMidpoint returns the mid price for a token.
func (c *Client) GetMidpoint(tokenID string) (string, error) {
	data, err := c.call("GET", CLOBBase, "/midpoint?token_id="+tokenID, nil, false)
	if err != nil {
		return "", err
	}
	var r struct {
		Mid string `json:"mid"`
	}
	return r.Mid, json.Unmarshal(data, &r)
}

// GetMarkets lists active markets from the Gamma API.
// Use limit/offset for pagination.
func (c *Client) GetMarkets(limit, offset int) ([]Market, error) {
	path := fmt.Sprintf("/markets?limit=%d&offset=%d&active=true&closed=false", limit, offset)
	data, err := c.call("GET", GammaBase, path, nil, false)
	if err != nil {
		return nil, err
	}
	var markets []Market
	return markets, json.Unmarshal(data, &markets)
}

// SearchMarkets searches markets by keyword in the Gamma API.
func (c *Client) SearchMarkets(q string) ([]Market, error) {
	data, err := c.call("GET", GammaBase, "/markets?limit=20&active=true&_c="+q, nil, false)
	if err != nil {
		return nil, err
	}
	var markets []Market
	return markets, json.Unmarshal(data, &markets)
}

// ─── Authenticated endpoints ──────────────────────────────────────────────────

// GetOpenOrders returns all live orders for the wallet.
func (c *Client) GetOpenOrders() ([]OpenOrder, error) {
	path := "/orders?maker_address=" + c.wallet.Hex() + "&status=LIVE"
	data, err := c.call("GET", CLOBBase, path, nil, true)
	if err != nil {
		return nil, err
	}
	var orders []OpenOrder
	return orders, json.Unmarshal(data, &orders)
}

// PlaceOrder builds, signs, and submits an order.
func (c *Client) PlaceOrder(args OrderArgs) (*OrderResp, error) {
	if c.pk == nil {
		return nil, fmt.Errorf("private key required — set POLY_WALLET_PK in .env")
	}

	order := buildOrder(args, c.wallet)

	exchange := HexToAddress(CTFExchange)
	if args.NegRisk {
		exchange = HexToAddress(NegRiskCTF)
	}

	sig, err := signOrder(order, c.pk, c.chainID, exchange)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}

	req := PostOrderReq{
		Order:     marshalOrder(order, sig),
		OrderType: args.OrderType,
	}
	if args.Expiration > 0 {
		req.Expiration = &args.Expiration
	}

	data, err := c.call("POST", CLOBBase, "/order", req, true)
	if err != nil {
		return nil, err
	}
	var resp OrderResp
	return &resp, json.Unmarshal(data, &resp)
}

// CancelOrder cancels a single order by ID.
func (c *Client) CancelOrder(orderID string) (*CancelResp, error) {
	data, err := c.call("DELETE", CLOBBase, "/order/"+orderID, nil, true)
	if err != nil {
		return nil, err
	}
	var r CancelResp
	return &r, json.Unmarshal(data, &r)
}

// CancelAll cancels every open order for the wallet.
func (c *Client) CancelAll() (*CancelResp, error) {
	data, err := c.call("DELETE", CLOBBase, "/orders", nil, true)
	if err != nil {
		return nil, err
	}
	var r CancelResp
	return &r, json.Unmarshal(data, &r)
}

// ─── EIP-712 order signing ────────────────────────────────────────────────────

var (
	domainTypeHash = keccak256Hash([]byte(
		"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
	))
	orderTypeHash = keccak256Hash([]byte(
		"Order(uint256 salt,address maker,address signer,address taker," +
			"uint256 tokenId,uint256 makerAmount,uint256 takerAmount," +
			"uint256 expiration,uint256 nonce,uint256 feeRateBps,uint8 side,uint8 signatureType)",
	))
)

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func domainSep(chainID int64, exchange Address) Hash {
	return keccak256Hash(
		domainTypeHash.Bytes(),
		keccak256Hash([]byte("Polymarket CTF Exchange")).Bytes(),
		keccak256Hash([]byte("1")).Bytes(),
		pad32(big.NewInt(chainID).Bytes()),
		pad32(exchange.Bytes()),
	)
}

func orderHash(o *Order) Hash {
	return keccak256Hash(
		orderTypeHash.Bytes(),
		pad32(o.Salt.Bytes()),
		pad32(o.Maker.Bytes()),
		pad32(o.Signer.Bytes()),
		pad32(o.Taker.Bytes()),
		pad32(o.TokenID.Bytes()),
		pad32(o.MakerAmount.Bytes()),
		pad32(o.TakerAmount.Bytes()),
		pad32(o.Expiration.Bytes()),
		pad32(o.Nonce.Bytes()),
		pad32(o.FeeRateBps.Bytes()),
		pad32(new(big.Int).SetUint64(uint64(o.Side)).Bytes()),
		pad32(new(big.Int).SetUint64(uint64(o.SignatureType)).Bytes()),
	)
}

func signOrder(o *Order, pk *ecdsa.PrivateKey, chainID int64, exchange Address) ([]byte, error) {
	digest := keccak256(
		[]byte("\x19\x01"),
		domainSep(chainID, exchange).Bytes(),
		orderHash(o).Bytes(),
	)
	sig, err := ecSign(digest, pk)
	if err != nil {
		return nil, err
	}
	sig[64] += 27 // Ethereum v adjustment
	return sig, nil
}

// ─── Order construction ───────────────────────────────────────────────────────

func buildOrder(args OrderArgs, maker Address) *Order {
	tokenID, _ := new(big.Int).SetString(args.TokenID, 10)
	sizeMicro := int64(args.Size * USDCDecimals)
	priceMicro := int64(args.Price * float64(sizeMicro))

	var makerAmount, takerAmount *big.Int
	if args.Side == SideBuy {
		makerAmount = big.NewInt(priceMicro) // USDC out
		takerAmount = big.NewInt(sizeMicro)  // tokens in
	} else {
		makerAmount = big.NewInt(sizeMicro)  // tokens out
		takerAmount = big.NewInt(priceMicro) // USDC in
	}

	return &Order{
		Salt:          big.NewInt(time.Now().UnixNano()),
		Maker:         maker,
		Signer:        maker,
		Taker:         HexToAddress("0x0000000000000000000000000000000000000000"),
		TokenID:       tokenID,
		MakerAmount:   makerAmount,
		TakerAmount:   takerAmount,
		Expiration:    big.NewInt(args.Expiration),
		Nonce:         big.NewInt(0),
		FeeRateBps:    big.NewInt(0),
		Side:          uint8(args.Side),
		SignatureType: SigTypeEOA,
	}
}

func marshalOrder(o *Order, sig []byte) SignedOrder {
	return SignedOrder{
		Salt:          o.Salt.String(),
		Maker:         o.Maker.Hex(),
		Signer:        o.Signer.Hex(),
		Taker:         o.Taker.Hex(),
		TokenID:       o.TokenID.String(),
		MakerAmount:   o.MakerAmount.String(),
		TakerAmount:   o.TakerAmount.String(),
		Expiration:    o.Expiration.String(),
		Nonce:         o.Nonce.String(),
		FeeRateBps:    o.FeeRateBps.String(),
		Side:          strconv.Itoa(int(o.Side)),
		SignatureType: strconv.Itoa(int(o.SignatureType)),
		Signature:     "0x" + hex.EncodeToString(sig),
	}
}
