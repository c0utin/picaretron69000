package polymarket

import (
	"math/big"
)

const (
	CLOBBase    = "https://clob.polymarket.com"
	GammaBase   = "https://gamma-api.polymarket.com"
	CTFExchange = "0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E"
	NegRiskCTF  = "0xC5d563A36AE78145C45a50134d48A1215220f80b"

	SideBuy      = 0
	SideSell     = 1
	SigTypeEOA   = 0
	USDCDecimals = 1_000_000
)

// Address is a 20-byte Ethereum address (replaces common.Address).
type Address [20]byte

// Bytes returns the address as a byte slice.
func (a Address) Bytes() []byte { return a[:] }

// Hex returns the checksumless hex string with 0x prefix.
func (a Address) Hex() string {
	return "0x" + encHex(a[:])
}

// Hash is a 32-byte hash (replaces common.Hash).
type Hash [32]byte

// Bytes returns the hash as a byte slice.
func (h Hash) Bytes() []byte { return h[:] }

// encHex is a minimal hex encoder to avoid importing encoding/hex here.
func encHex(b []byte) string {
	const hextable = "0123456789abcdef"
	dst := make([]byte, len(b)*2)
	for i, v := range b {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
	return string(dst)
}

// HexToAddress decodes a hex string (with or without 0x prefix) into an Address.
func HexToAddress(s string) Address {
	s = trimHexPrefix(s)
	var a Address
	decHex(a[:], s)
	return a
}

func trimHexPrefix(s string) string {
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return s[2:]
	}
	return s
}

func decHex(dst []byte, src string) {
	// Pad short strings on the left
	if len(src) < len(dst)*2 {
		pad := make([]byte, len(dst)*2-len(src))
		for i := range pad {
			pad[i] = '0'
		}
		src = string(pad) + src
	}
	for i := 0; i < len(dst) && i*2+1 < len(src); i++ {
		dst[i] = unhex(src[i*2])<<4 | unhex(src[i*2+1])
	}
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10
	default:
		return 0
	}
}

// Order is the EIP-712 struct sent to the CTF Exchange contract.
type Order struct {
	Salt          *big.Int
	Maker         Address
	Signer        Address
	Taker         Address
	TokenID       *big.Int
	MakerAmount   *big.Int
	TakerAmount   *big.Int
	Expiration    *big.Int
	Nonce         *big.Int
	FeeRateBps    *big.Int
	Side          uint8
	SignatureType uint8
}

// OrderArgs is the user-facing input for placing an order.
type OrderArgs struct {
	TokenID    string  // market token ID (decimal string)
	Price      float64 // probability 0.0–1.0
	Size       float64 // number of outcome tokens
	Side       int     // SideBuy or SideSell
	OrderType  string  // "GTC" | "GTD" | "FOK" | "FAK"
	Expiration int64   // unix ts, 0 = no expiry (GTC)
	NegRisk    bool    // true = use NegRisk CTF Exchange
}

// --- API response types ---

type SignedOrder struct {
	Salt          string `json:"salt"`
	Maker         string `json:"maker"`
	Signer        string `json:"signer"`
	Taker         string `json:"taker"`
	TokenID       string `json:"tokenId"`
	MakerAmount   string `json:"makerAmount"`
	TakerAmount   string `json:"takerAmount"`
	Expiration    string `json:"expiration"`
	Nonce         string `json:"nonce"`
	FeeRateBps    string `json:"feeRateBps"`
	Side          string `json:"side"`
	SignatureType string  `json:"signatureType"`
	Signature     string `json:"signature"`
}

type PostOrderReq struct {
	Order      SignedOrder `json:"order"`
	OrderType  string      `json:"orderType"`
	Expiration *int64      `json:"expiration,omitempty"`
}

type OrderResp struct {
	OrderID  string `json:"orderID"`
	Status   string `json:"status"`
	ErrorMsg string `json:"errorMsg,omitempty"`
}

type CancelResp struct {
	Canceled    []string `json:"canceled"`
	NotCanceled []string `json:"not_canceled"`
}

type Orderbook struct {
	Market string  `json:"market"`
	Bids   []Level `json:"bids"`
	Asks   []Level `json:"asks"`
}

type Level struct {
	Price string `json:"price"`
	Size  string `json:"size"`
}

type OpenOrder struct {
	ID            string `json:"id"`
	Asset         string `json:"asset_id"`
	Side          string `json:"side"`
	Price         string `json:"price"`
	OriginalSize  string `json:"original_size"`
	SizeMatched   string `json:"size_matched"`
	Status        string `json:"status"`
	CreatedAt     int64  `json:"created_at"`
}

type Market struct {
	Question      string   `json:"question"`
	ConditionID   string   `json:"conditionId"`
	Slug          string   `json:"slug"`
	Active        bool     `json:"active"`
	Outcomes      []string `json:"outcomes,omitempty"`
	OutcomePrices []string `json:"outcomePrices,omitempty"`
	Volume        string   `json:"volume"`
	Tokens        []struct {
		TokenID string `json:"token_id"`
		Outcome string `json:"outcome"`
	} `json:"tokens,omitempty"`
}
