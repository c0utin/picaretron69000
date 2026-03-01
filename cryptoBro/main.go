package main

import (
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
)

// ─── Constants ────────────────────────────────────────────────────────────────

const (
	reqTimeout = 15 * time.Second
	maxPerFeed = 6
)


// ─── Core Types ───────────────────────────────────────────────────────────────

type NewsItem struct {
	Title     string
	Source    string
	URL       string
	Summary   string
	Published time.Time
	Score     int    // Reddit upvotes
	Prob      string // Polymarket probability
}

type FearGreedData struct {
	Value          int
	Classification string
}

// ─── XML Feed Structures ──────────────────────────────────────────────────────

type RSSFeed struct {
	XMLName xml.Name `xml:"rss"`
	Channel struct {
		Items []struct {
			Title       string `xml:"title"`
			Link        string `xml:"link"`
			Description string `xml:"description"`
			PubDate     string `xml:"pubDate"`
		} `xml:"item"`
	} `xml:"channel"`
}

type AtomFeed struct {
	XMLName xml.Name `xml:"feed"`
	Entries []struct {
		Title struct {
			Value string `xml:",chardata"`
		} `xml:"title"`
		Link struct {
			Href string `xml:"href,attr"`
		} `xml:"link"`
		Summary   string `xml:"summary"`
		Content   string `xml:"content"`
		Published string `xml:"published"`
		Updated   string `xml:"updated"`
	} `xml:"entry"`
}

// ─── HTTP Client ──────────────────────────────────────────────────────────────

var httpClient = &http.Client{Timeout: reqTimeout}

func fetch(url, ua string) ([]byte, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if ua == "" {
		ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/rss+xml,application/atom+xml,application/json,text/html,*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 5<<20)) // 5 MB cap
}

// cleanURL strips UTM tracking params and other noise from URLs.
func cleanURL(u string) string {
	if i := strings.Index(u, "?utm_"); i != -1 {
		return u[:i]
	}
	if i := strings.Index(u, "&utm_"); i != -1 {
		return u[:i]
	}
	if strings.HasSuffix(u, "?oc=5") {
		return u[:len(u)-5]
	}
	return u
}

// validTitle returns true if the title is meaningful (not a ticker stub, etc.)
func validTitle(t string) bool {
	return len([]rune(t)) >= 15
}

// ─── Scrapers ─────────────────────────────────────────────────────────────────

// scrapeRSS handles both RSS 2.0 and Atom 1.0 feeds.
func scrapeRSS(source, feedURL string) ([]NewsItem, error) {
	body, err := fetch(feedURL, "")
	if err != nil {
		return nil, err
	}

	// Try RSS 2.0
	var rss RSSFeed
	if xml.Unmarshal(body, &rss) == nil && len(rss.Channel.Items) > 0 {
		var items []NewsItem
		for _, it := range rss.Channel.Items {
			if len(items) >= maxPerFeed {
				break
			}
			title := cleanText(it.Title)
			if !validTitle(title) {
				continue
			}
			pub, _ := parseDate(it.PubDate)
			items = append(items, NewsItem{
				Title:     title,
				Source:    source,
				URL:       cleanURL(strings.TrimSpace(it.Link)),
				Published: pub,
			})
		}
		return items, nil
	}

	// Try Atom
	var atom AtomFeed
	if xml.Unmarshal(body, &atom) == nil && len(atom.Entries) > 0 {
		var items []NewsItem
		for _, e := range atom.Entries {
			if len(items) >= maxPerFeed {
				break
			}
			title := cleanText(e.Title.Value)
			if !validTitle(title) {
				continue
			}
			pubStr := e.Published
			if pubStr == "" {
				pubStr = e.Updated
			}
			pub, _ := time.Parse(time.RFC3339, strings.TrimSpace(pubStr))
			items = append(items, NewsItem{
				Title:     title,
				Source:    source,
				URL:       cleanURL(e.Link.Href),
				Published: pub,
			})
		}
		return items, nil
	}

	return nil, fmt.Errorf("unrecognized feed format")
}

// scrapeFearGreed fetches the Crypto Fear & Greed Index.
func scrapeFearGreed() (FearGreedData, error) {
	body, err := fetch("https://api.alternative.me/fng/?limit=1", "CryptoBot/1.0")
	if err != nil {
		return FearGreedData{}, err
	}
	var resp struct {
		Data []struct {
			Value               string `json:"value"`
			ValueClassification string `json:"value_classification"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || len(resp.Data) == 0 {
		return FearGreedData{}, fmt.Errorf("parse failed")
	}
	val, _ := strconv.Atoi(resp.Data[0].Value)
	return FearGreedData{Value: val, Classification: resp.Data[0].ValueClassification}, nil
}


// wordMatch checks if a keyword appears as a whole word (not inside another word).
func wordMatch(text, keyword string) bool {
	re, err := regexp.Compile(`(?i)\b` + regexp.QuoteMeta(keyword) + `\b`)
	if err != nil {
		return strings.Contains(text, keyword)
	}
	return re.MatchString(text)
}

// scrapePolymarket fetches active prediction markets from Polymarket Gamma API.
func scrapePolymarket() ([]NewsItem, error) {
	// Crypto + macro relevant keywords — whole-word matched to avoid false positives.
	// "election" removed: too generic (matches Guinea-Bissau, Lyon mayoral, etc.)
	keywords := []string{
		"bitcoin", "btc", "ethereum", "eth", "crypto", "fed",
		"federal reserve", "rate cut", "rate hike", "inflation",
		"recession", "gdp", "war", "sanctions",
		"dollar", "gold", "oil", "trump", "tariff",
		"coinbase", "binance", "sec", "regulation", "stablecoin",
	}
	const minVolume = 10_000.0 // ignore micro-markets

	body, err := fetch(
		"https://gamma-api.polymarket.com/markets?limit=100&active=true&closed=false&order=volume&ascending=false",
		"CryptoBot/1.0",
	)
	if err != nil {
		return nil, err
	}

	var markets []struct {
		ID            string `json:"id"`
		Question      string `json:"question"`
		Slug          string `json:"slug"`
		OutcomePrices string `json:"outcomePrices"`
		Outcomes      string `json:"outcomes"`
		Volume        string `json:"volume"`
		EndDate       string `json:"endDate"`
	}
	if err := json.Unmarshal(body, &markets); err != nil {
		return nil, err
	}

	var items []NewsItem
	for _, m := range markets {
		q := strings.ToLower(m.Question)
		relevant := false
		for _, kw := range keywords {
			if wordMatch(q, kw) {
				relevant = true
				break
			}
		}
		if !relevant {
			continue
		}

		// Parse outcome prices (JSON array string like `["0.72","0.28"]`)
		var prices []string
		_ = json.Unmarshal([]byte(m.OutcomePrices), &prices)

		prob := ""
		if len(prices) > 0 {
			p, _ := strconv.ParseFloat(prices[0], 64)
			prob = fmt.Sprintf("YES %.0f%%", p*100)
		}

		// Parse volume
		v, _ := strconv.ParseFloat(m.Volume, 64)
		if v < minVolume {
			continue
		}
		var vol string
		switch {
		case v >= 1_000_000:
			vol = fmt.Sprintf("$%.1fM", v/1_000_000)
		default:
			vol = fmt.Sprintf("$%.0fK", v/1_000)
		}

		meta := prob
		if vol != "" {
			meta += " " + vol
		}

		items = append(items, NewsItem{
			Title:  m.Question,
			Source: "Polymarket",
			URL:    "https://polymarket.com/market/" + m.Slug,
			Prob:   meta,
		})

		if len(items) >= maxPerFeed {
			break
		}
	}
	return items, nil
}

// scrapeGlint attempts to scrape Glint Trade Terminal (JS-rendered).
func scrapeGlint() ([]NewsItem, error) {
	body, err := fetch("https://glint.trade/terminal", "")
	if err != nil {
		return nil, err
	}

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var texts []string
	doc.Find("h1,h2,h3,h4,h5,p,li,[class*='title'],[class*='head'],[class*='news'],[class*='market'],[class*='event'],[class*='feed']").
		Each(func(_ int, s *goquery.Selection) {
			t := cleanText(s.Text())
			if len(t) >= 20 && len(t) <= 300 && !seen[t] {
				seen[t] = true
				texts = append(texts, t)
			}
		})

	if len(texts) == 0 {
		return []NewsItem{{
			Title:   "Glint Trade Terminal — JavaScript-rendered app",
			Source:  "Glint.trade",
			URL:     "https://glint.trade/terminal",
			Summary: "Real-time prediction market intelligence. Requires JS — open in browser for live data.",
		}}, nil
	}

	var items []NewsItem
	for i, t := range texts {
		if i >= maxPerFeed {
			break
		}
		items = append(items, NewsItem{
			Title:  truncate(t, 120),
			Source: "Glint.trade Terminal",
			URL:    "https://glint.trade/terminal",
		})
	}
	return items, nil
}


// ─── Text Helpers ─────────────────────────────────────────────────────────────

func stripTags(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		if r == '<' {
			in = true
		} else if r == '>' {
			in = false
		} else if !in {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var htmlEntities = strings.NewReplacer(
	"&amp;", "&", "&lt;", "<", "&gt;", ">",
	"&quot;", `"`, "&#39;", "'", "&apos;", "'",
	"&nbsp;", " ", "&#8217;", "'", "&#8216;", "'",
	"&#8220;", `"`, "&#8221;", `"`, "&#8211;", "–",
	"&#8212;", "—", "&#160;", " ",
)

func cleanText(s string) string {
	s = stripTags(s)
	s = htmlEntities.Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func timeAgo(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

var dateFmts = []string{
	time.RFC1123Z,
	time.RFC1123,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 +0000",
	"Mon, 02 Jan 2006 15:04:05 MST",
	"Mon, 2 Jan 2006 15:04:05 MST",
}

func parseDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, f := range dateFmts {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable: %s", s)
}

// ─── Report Printer ───────────────────────────────────────────────────────────

func sec(title string) { fmt.Printf("\n=== %s ===\n", title) }

func printFearGreed(fg FearGreedData) {
	barW := 40
	filled := fg.Value * barW / 100
	bar := strings.Repeat("█", filled) + strings.Repeat("░", barW-filled)
	fmt.Printf("SENTIMENT: %d/100 %s [%s]\n", fg.Value, strings.ToUpper(fg.Classification), bar)
}

func printItems(items []NewsItem, showScore, showProb bool) {
	if len(items) == 0 {
		fmt.Println("(none)")
		return
	}
	for _, it := range items {
		age := timeAgo(it.Published)
		src := it.Source
		// shorten known long source names
		src = strings.NewReplacer(
			"Reddit r/CryptoCurrency", "Reddit",
			"Google News: ", "",
			"Bitcoin Magazine", "BtcMag",
		).Replace(src)

		if showProb && it.Prob != "" {
			fmt.Printf("%s | %s\n  %s\n", it.Prob, it.Title, it.URL)
		} else if showScore && it.Score > 0 {
			fmt.Printf("[↑%d|%s] %s\n  %s\n", it.Score, age, it.Title, it.URL)
		} else if age != "" {
			fmt.Printf("[%s|%s] %s\n  %s\n", age, src, it.Title, it.URL)
		} else {
			fmt.Printf("[%s] %s\n  %s\n", src, it.Title, it.URL)
		}
	}
}

// extractTopics counts keyword frequency across all titles.
func extractTopics(items []NewsItem, topN int) []string {
	stop := map[string]bool{
		"the": true, "a": true, "an": true, "and": true, "or": true,
		"for": true, "of": true, "in": true, "on": true, "at": true,
		"to": true, "is": true, "are": true, "was": true, "be": true,
		"as": true, "it": true, "its": true, "by": true, "with": true,
		"from": true, "that": true, "this": true, "not": true, "but": true,
		"new": true, "how": true, "why": true, "what": true, "will": true,
		"can": true, "has": true, "have": true, "been": true, "after": true,
		"over": true, "just": true, "more": true, "into": true, "out": true,
		"up": true, "all": true, "if": true, "no": true, "about": true,
		"says": true, "say": true, "amid": true, "could": true,
	}
	freq := map[string]int{}
	for _, item := range items {
		for _, w := range strings.Fields(strings.ToLower(item.Title)) {
			w = strings.Trim(w, ".,!?:;\"'()[]–—")
			if len(w) >= 4 && !stop[w] {
				freq[w]++
			}
		}
	}

	type kv struct{ k string; v int }
	var pairs []kv
	for k, v := range freq {
		if v >= 2 {
			pairs = append(pairs, kv{k, v})
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].v > pairs[j].v })

	var out []string
	for i, p := range pairs {
		if i >= topN {
			break
		}
		out = append(out, fmt.Sprintf("%s(%d)", p.k, p.v))
	}
	return out
}

// ─── Main ─────────────────────────────────────────────────────────────────────

func main() {
	analyze := flag.Bool("analyze", false, "pipe report to local claude CLI for AI analysis")
	flag.BoolVar(analyze, "a", false, "shorthand for --analyze")
	trade := flag.Bool("trade", false, "fetch pools, ask claude which to trade, execute via Polymarket API")
	flag.BoolVar(trade, "t", false, "shorthand for --trade")
	flag.Parse()

	fmt.Fprintln(os.Stderr, "fetching...")

	rssFeeds := []struct{ name, url string }{
		{"CoinTelegraph", "https://cointelegraph.com/rss"},
		{"CoinDesk", "https://www.coindesk.com/arc/outboundfeeds/rss/"},
		{"Decrypt", "https://decrypt.co/feed"},
		{"Bitcoin Magazine", "https://bitcoinmagazine.com/feed"},
		{"CryptoSlate", "https://cryptoslate.com/feed/"},
		{"The Block", "https://www.theblock.co/rss.xml"},
		{"Google News: Crypto", "https://news.google.com/rss/search?q=bitcoin+crypto+market&hl=en-US&gl=US&ceid=US:en"},
		{"Google News: Regulation", "https://news.google.com/rss/search?q=crypto+SEC+regulation+CFTC&hl=en-US&gl=US&ceid=US:en"},
		{"Google News: Fed+Macro", "https://news.google.com/rss/search?q=federal+reserve+interest+rate+inflation+economy&hl=en-US&gl=US&ceid=US:en"},
		{"Google News: Geopolitics", "https://news.google.com/rss/search?q=geopolitics+war+sanctions+oil+gold&hl=en-US&gl=US&ceid=US:en"},
	}

	var (
		mu             sync.Mutex
		allNews        []NewsItem
		polymarketNews []NewsItem
		glintNews      []NewsItem
		fearGreed      FearGreedData
		fetchErrs      []string
	)

	addErr := func(src string, err error) {
		mu.Lock()
		fetchErrs = append(fetchErrs, fmt.Sprintf("%-24s %v", src+":", err))
		mu.Unlock()
	}

	var wg sync.WaitGroup

	// Fear & Greed Index
	wg.Add(1)
	go func() {
		defer wg.Done()
		fg, err := scrapeFearGreed()
		if err != nil {
			addErr("fear-greed-api", err)
			return
		}
		mu.Lock()
		fearGreed = fg
		mu.Unlock()
	}()

	// RSS Feeds
	for _, feed := range rssFeeds {
		wg.Add(1)
		go func(name, url string) {
			defer wg.Done()
			items, err := scrapeRSS(name, url)
			if err != nil {
				addErr(name, err)
				return
			}
			mu.Lock()
			allNews = append(allNews, items...)
			mu.Unlock()
		}(feed.name, feed.url)
	}

	// Polymarket
	wg.Add(1)
	go func() {
		defer wg.Done()
		items, err := scrapePolymarket()
		if err != nil {
			addErr("polymarket", err)
			return
		}
		mu.Lock()
		polymarketNews = items
		mu.Unlock()
	}()

	// Glint Trade
	wg.Add(1)
	go func() {
		defer wg.Done()
		items, err := scrapeGlint()
		if err != nil {
			addErr("glint.trade", err)
			return
		}
		mu.Lock()
		glintNews = items
		mu.Unlock()
	}()

	wg.Wait()

	// Drop articles older than 7 days (Google News can return very old results)
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	filtered := allNews[:0]
	for _, item := range allNews {
		if item.Published.IsZero() || item.Published.After(cutoff) {
			filtered = append(filtered, item)
		}
	}
	allNews = filtered

	// Sort by newest first
	sort.Slice(allNews, func(i, j int) bool {
		return allNews[i].Published.After(allNews[j].Published)
	})

	// ── Print Report ──────────────────────────────────────────────────────────

	fmt.Printf("CRYPTO INTEL REPORT | %s UTC\n", time.Now().UTC().Format("2006-01-02 15:04"))

	if fearGreed.Value > 0 {
		printFearGreed(fearGreed)
	}

	if len(allNews) > 0 {
		topics := extractTopics(allNews, 10)
		if len(topics) > 0 {
			fmt.Printf("TOPICS: %s\n", strings.Join(topics, " "))
		}
	}

	sec(fmt.Sprintf("NEWS (%d articles)", len(allNews)))
	printItems(allNews, false, false)

	if len(polymarketNews) > 0 {
		sec("POLYMARKET")
		printItems(polymarketNews, false, true)
	}

	if len(glintNews) > 0 {
		sec("GLINT.TRADE")
		printItems(glintNews, false, false)
	}

	if len(fetchErrs) > 0 {
		sec("WARNINGS")
		for _, e := range fetchErrs {
			fmt.Printf("! %s\n", e)
		}
	}

	fmt.Printf("\n--- %d feeds | %d news | %d markets ---\n",
		len(rssFeeds), len(allNews), len(polymarketNews))

	if *analyze {
		runAnalysis(fearGreed, allNews, polymarketNews, os.Stdout)
	}

	if *trade {
		runTradeFlow(fearGreed, allNews)
	}
}
