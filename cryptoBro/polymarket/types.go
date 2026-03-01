package polymarket

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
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

// Order is the EIP-712 struct sent to the CTF Exchange contract.
type Order struct {
	Salt          *big.Int
	Maker         common.Address
	Signer        common.Address
	Taker         common.Address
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
