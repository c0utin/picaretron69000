package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"cryptobro/polymarket"
)

// TradeDecision is the structured JSON Claude returns.
type TradeDecision struct {
	Trade     bool    `json:"trade"`
	TokenID   string  `json:"token_id"`
	Price     float64 `json:"price"`   // 0.0–1.0 probability
	Size      float64 `json:"size"`    // USDC amount
	Market    string  `json:"market"`  // question (for display)
	Outcome   string  `json:"outcome"` // "YES" or "NO"
	Reasoning string  `json:"reasoning"`
}

// loadEnv reads a .env file and sets environment variables.
func loadEnv() {
	f, err := os.Open(".env")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			os.Setenv(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
}

// loadPolyClient creates a Polymarket client from .env vars.
func loadPolyClient() (*polymarket.Client, error) {
	loadEnv()
	apiKey     := os.Getenv("POLY_API_KEY")
	secret     := os.Getenv("POLY_SECRET")
	passphrase := os.Getenv("POLY_PASSPHRASE")
	pk         := os.Getenv("POLY_WALLET_PK")

	chainID := int64(137)
	if n, err := strconv.ParseInt(os.Getenv("POLY_CHAIN_ID"), 10, 64); err == nil {
		chainID = n
	}

	if pk == "" {
		return polymarket.NewReadOnly(apiKey, secret, passphrase)
	}
	return polymarket.New(apiKey, secret, passphrase, pk, chainID)
}

// buildTradingPrompt creates the full prompt for Claude's trade decision.
func buildTradingPrompt(fg FearGreedData, news []NewsItem, markets []polymarket.Market) string {
	var b strings.Builder

	b.WriteString("You are a crypto prediction market trader. Based on the market intelligence below, decide whether to place a trade on Polymarket.\n\n")
	b.WriteString("RULES:\n")
	b.WriteString("- Only trade with HIGH confidence (strong recent news signal)\n")
	b.WriteString("- Max size: $20 USDC\n")
	b.WriteString("- Respond ONLY with the JSON block, nothing else\n\n")

	b.WriteString(fmt.Sprintf("DATE: %s UTC\n", time.Now().UTC().Format("2006-01-02 15:04")))
	if fg.Value > 0 {
		b.WriteString(fmt.Sprintf("FEAR/GREED: %d/100 (%s)\n", fg.Value, fg.Classification))
	}

	if len(news) > 0 {
		if topics := extractTopics(news, 10); len(topics) > 0 {
			b.WriteString(fmt.Sprintf("TRENDING: %s\n", strings.Join(topics, " ")))
		}
		b.WriteString("\nNEWS:\n")
		cap := len(news)
		if cap > 25 {
			cap = 25
		}
		for _, it := range news[:cap] {
			if age := timeAgo(it.Published); age != "" {
				b.WriteString(fmt.Sprintf("- [%s] %s\n", age, it.Title))
			} else {
				b.WriteString(fmt.Sprintf("- %s\n", it.Title))
			}
		}
	}

	if len(markets) > 0 {
		b.WriteString("\nOPEN POLYMARKET POOLS:\n")
		for i, m := range markets {
			b.WriteString(fmt.Sprintf("%d. %s\n", i+1, m.Question))
			for j, tok := range m.Tokens {
				prob := ""
				if j < len(m.OutcomePrices) {
					if p, err := strconv.ParseFloat(m.OutcomePrices[j], 64); err == nil {
						prob = fmt.Sprintf(" %.0f%%", p*100)
					}
				}
				b.WriteString(fmt.Sprintf("   %s%s  token_id:%s\n", tok.Outcome, prob, tok.TokenID))
			}
			if v, err := strconv.ParseFloat(m.Volume, 64); err == nil && v > 0 {
				if v >= 1_000_000 {
					b.WriteString(fmt.Sprintf("   vol:$%.1fM\n", v/1_000_000))
				} else {
					b.WriteString(fmt.Sprintf("   vol:$%.0fK\n", v/1_000))
				}
			}
		}
	}

	b.WriteString("\nOUTPUT — respond ONLY with one of these JSON objects, no markdown, no explanation:\n")
	b.WriteString(`{"trade":true,"token_id":"<id from list>","price":<0.0-1.0>,"size":<1-20>,"market":"<question>","outcome":"<YES|NO>","reasoning":"<one sentence>"}`)
	b.WriteString("\n")
	b.WriteString(`{"trade":false,"reasoning":"<one sentence>"}`)
	b.WriteString("\n")

	return b.String()
}

// parseDecision extracts a TradeDecision from Claude's raw response.
func parseDecision(output string) (*TradeDecision, error) {
	// Try ```json ... ``` block first
	re := regexp.MustCompile("(?s)```(?:json)?\\s*(\\{[^`]+\\})\\s*```")
	if m := re.FindStringSubmatch(output); len(m) > 1 {
		var d TradeDecision
		return &d, json.Unmarshal([]byte(strings.TrimSpace(m[1])), &d)
	}
	// Fall back: find raw JSON object containing "trade" key
	re2 := regexp.MustCompile(`(?s)\{[^{}]*"trade"\s*:[^{}]*\}`)
	if m := re2.FindString(output); m != "" {
		var d TradeDecision
		return &d, json.Unmarshal([]byte(m), &d)
	}
	return nil, fmt.Errorf("no decision JSON in response")
}

// confirm asks the user y/n.
func confirm(prompt string) bool {
	fmt.Print(prompt + " [y/N]: ")
	sc := bufio.NewScanner(os.Stdin)
	sc.Scan()
	return strings.ToLower(strings.TrimSpace(sc.Text())) == "y"
}

// runTradeFlow: fetch pools → build prompt → ask Claude → execute.
func runTradeFlow(fg FearGreedData, news []NewsItem) {
	fmt.Fprintln(os.Stderr, "connecting to polymarket...")
	client, err := loadPolyClient()
	if err != nil {
		fmt.Printf("! polymarket client: %v\n", err)
		return
	}

	fmt.Fprintln(os.Stderr, "fetching open pools...")
	markets, err := client.GetMarkets(100, 0)
	if err != nil {
		fmt.Printf("! get markets: %v\n", err)
		return
	}

	// Filter to crypto/macro relevant markets that have tradeable tokens.
	var relevant []polymarket.Market
	for _, m := range markets {
		if len(m.Tokens) == 0 {
			continue
		}
		q := strings.ToLower(m.Question)
		for _, kw := range cryptoKeywords {
			if wordMatch(q, kw) {
				relevant = append(relevant, m)
				break
			}
		}
		if len(relevant) >= 20 {
			break
		}
	}

	// Print open pools
	fmt.Printf("\n=== OPEN POOLS (%d relevant of %d) ===\n", len(relevant), len(markets))
	for i, m := range relevant {
		fmt.Printf("%d. %s\n", i+1, m.Question)
		for j, tok := range m.Tokens {
			prob := ""
			if j < len(m.OutcomePrices) {
				if p, err := strconv.ParseFloat(m.OutcomePrices[j], 64); err == nil {
					prob = fmt.Sprintf(" %.0f%%", p*100)
				}
			}
			fmt.Printf("   %s%s\n", tok.Outcome, prob)
		}
	}

	// Ask Claude
	fmt.Fprintln(os.Stderr, "\nasking claude...")
	prompt := buildTradingPrompt(fg, news, relevant)
	response, err := askClaude(prompt)
	if err != nil {
		fmt.Printf("! claude: %v\n", err)
		return
	}

	fmt.Println("\n=== CLAUDE DECISION ===")
	fmt.Println(response)

	// Parse decision
	decision, err := parseDecision(response)
	if err != nil {
		fmt.Printf("! parse decision: %v\n", err)
		return
	}

	if !decision.Trade {
		fmt.Printf("\nNO TRADE: %s\n", decision.Reasoning)
		return
	}

	if decision.TokenID == "" {
		fmt.Println("! decision missing token_id")
		return
	}
	if decision.Size > 20 {
		decision.Size = 20
	}

	fmt.Printf("\nPROPOSED TRADE:\n  Market:  %s\n  Outcome: %s @ %.0f%%\n  Size:    $%.2f USDC\n  Reason:  %s\n",
		decision.Market, decision.Outcome, decision.Price*100, decision.Size, decision.Reasoning)

	if os.Getenv("POLY_WALLET_PK") == "" {
		fmt.Println("\n! POLY_WALLET_PK not set in .env — cannot place orders")
		return
	}

	if !confirm("\nExecute trade?") {
		fmt.Println("cancelled")
		return
	}

	resp, err := client.PlaceOrder(polymarket.OrderArgs{
		TokenID:   decision.TokenID,
		Price:     decision.Price,
		Size:      decision.Size,
		Side:      polymarket.SideBuy,
		OrderType: "GTC",
	})
	if err != nil {
		fmt.Printf("! order failed: %v\n", err)
		return
	}
	fmt.Printf("ORDER: %s | status: %s\n", resp.OrderID, resp.Status)
	if resp.ErrorMsg != "" {
		fmt.Printf("error: %s\n", resp.ErrorMsg)
	}
}
