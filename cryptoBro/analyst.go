package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// askClaude pipes a prompt to the local claude CLI and returns the captured output.
// Used by the trade flow where we need to parse Claude's response.
func askClaude(prompt string) (string, error) {
	path, err := exec.LookPath("claude")
	if err != nil {
		return "", fmt.Errorf("claude CLI not found in PATH (install: npm i -g @anthropic-ai/claude-code): %w", err)
	}
	cmd := exec.Command(path, "-p", "--model", "claude-opus-4-6")
	cmd.Stdin = strings.NewReader(prompt)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// buildPrompt formats all scraped data into a compact prompt for Claude.
func buildPrompt(fg FearGreedData, news []NewsItem, poly []NewsItem) string {
	var b strings.Builder

	b.WriteString("You are a crypto market analyst. Analyze the following real-time market intelligence and give a concise summary: key signals, risks, opportunities, and a short market outlook. Be direct, no fluff.\n\n")
	b.WriteString(fmt.Sprintf("DATE: %s UTC\n", time.Now().UTC().Format("2006-01-02 15:04")))

	if fg.Value > 0 {
		b.WriteString(fmt.Sprintf("FEAR/GREED: %d/100 (%s)\n", fg.Value, fg.Classification))
	}

	if len(news) > 0 {
		topics := extractTopics(news, 12)
		if len(topics) > 0 {
			b.WriteString(fmt.Sprintf("TRENDING TOPICS: %s\n", strings.Join(topics, " ")))
		}
		b.WriteString("\nNEWS HEADLINES:\n")
		for _, it := range news {
			age := timeAgo(it.Published)
			if age != "" {
				b.WriteString(fmt.Sprintf("- [%s|%s] %s\n", age, it.Source, it.Title))
			} else {
				b.WriteString(fmt.Sprintf("- [%s] %s\n", it.Source, it.Title))
			}
		}
	}

	if len(poly) > 0 {
		b.WriteString("\nPOLYMARKET PREDICTION MARKETS:\n")
		for _, it := range poly {
			b.WriteString(fmt.Sprintf("- %s | %s\n", it.Prob, it.Title))
		}
	}

	b.WriteString("\nProvide your analysis:")
	return b.String()
}

// analyzeWithClaude pipes the prompt to the local claude CLI and streams output.
func analyzeWithClaude(prompt string) error {
	// Try `claude` CLI — available when running inside Claude Code or installed globally.
	path, err := exec.LookPath("claude")
	if err != nil {
		return fmt.Errorf("claude CLI not found in PATH: %w\n(run: npm install -g @anthropic-ai/claude-code)", err)
	}

	// Use `claude -p` (print mode) so it reads stdin, prints to stdout, and exits.
	cmd := exec.Command(path, "-p", "--model", "claude-opus-4-6")
	cmd.Stdin = strings.NewReader(prompt)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		// Fallback: try without model flag (older versions)
		cmd2 := exec.Command(path, "-p")
		cmd2.Stdin = strings.NewReader(prompt)
		cmd2.Stdout = os.Stdout
		cmd2.Stderr = os.Stderr
		return cmd2.Run()
	}
	return nil
}

// runAnalysis is the entry point called from main after data collection.
func runAnalysis(fg FearGreedData, news []NewsItem, poly []NewsItem, w io.Writer) {
	fmt.Fprintln(w, "\n=== CLAUDE ANALYSIS ===")

	prompt := buildPrompt(fg, news, poly)
	if err := analyzeWithClaude(prompt); err != nil {
		fmt.Fprintf(w, "! analysis failed: %v\n", err)
	}
}
