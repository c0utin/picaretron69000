package polymarket

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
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
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Client is the Polymarket CLOB client.
type Client struct {
	apiKey     string
	secret     []byte // base64-decoded
	passphrase string
	wallet     common.Address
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
	pk, err := crypto.HexToECDSA(strings.TrimPrefix(privKeyHex, "0x"))
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	return &Client{
		apiKey:     apiKey,
		secret:     secretBytes,
		passphrase: passphrase,
		wallet:     crypto.PubkeyToAddress(pk.PublicKey),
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

	exchange := common.HexToAddress(CTFExchange)
	if args.NegRisk {
		exchange = common.HexToAddress(NegRiskCTF)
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
	domainTypeHash = crypto.Keccak256Hash([]byte(
		"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
	))
	orderTypeHash = crypto.Keccak256Hash([]byte(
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

func domainSep(chainID int64, exchange common.Address) common.Hash {
	return crypto.Keccak256Hash(
		domainTypeHash.Bytes(),
		crypto.Keccak256Hash([]byte("Polymarket CTF Exchange")).Bytes(),
		crypto.Keccak256Hash([]byte("1")).Bytes(),
		pad32(big.NewInt(chainID).Bytes()),
		pad32(exchange.Bytes()),
	)
}

func orderHash(o *Order) common.Hash {
	return crypto.Keccak256Hash(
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

func signOrder(o *Order, pk *ecdsa.PrivateKey, chainID int64, exchange common.Address) ([]byte, error) {
	digest := crypto.Keccak256Hash(
		[]byte("\x19\x01"),
		domainSep(chainID, exchange).Bytes(),
		orderHash(o).Bytes(),
	)
	sig, err := crypto.Sign(digest.Bytes(), pk)
	if err != nil {
		return nil, err
	}
	sig[64] += 27 // Ethereum v adjustment
	return sig, nil
}

// ─── Order construction ───────────────────────────────────────────────────────

func buildOrder(args OrderArgs, maker common.Address) *Order {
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
		Taker:         common.HexToAddress("0x0000000000000000000000000000000000000000"),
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
