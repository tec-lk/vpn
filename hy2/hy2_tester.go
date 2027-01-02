package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultTargetSNI = "youtube.com"
	defaultTestURL   = "http://cp.cloudflare.com/generate_204"
	defaultYTTestURL = "https://www.youtube.com/generate_204"
	defaultOutFile   = "hy2/hy2-working.txt"
	defaultOutB64    = "hy2/hy2-working-base64.txt"
	defaultStateFile = "hy2/hy2-state.json"
	defaultMaxTest   = 0 // 0 = test ALL unique Hysteria 2 configs
	defaultBatchSize = 60
	batchConcurrency = 3
	retryBatchSize   = 30
	retryConcurrency = 2
	fetchTimeout     = 10 * time.Second
	dnsTimeout       = 3 * time.Second
	dnsConcurrency   = 64
	defaultProxySec  = 6
	defaultRetrySec  = 10
	defaultYTSec     = 6
	maxFeedBytes     = 15 << 20 // 15 MiB per feed
	baseListenPort   = 25000
	portStride       = defaultBatchSize + 40
	portSlotCount    = 30 // local ports stay within 25000..27959
	ytUserAgent      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

type prevSeed struct {
	uri     string
	misses  int
	lastOK  string
	country string
}

type stateEntry struct {
	URI       string `json:"uri"`
	Country   string `json:"country,omitempty"`
	Misses    int    `json:"misses"`
	LastOK    string `json:"last_ok,omitempty"`
	LastCheck string `json:"last_check,omitempty"`
}

type hy2Node struct {
	host        string
	port        int
	obfsType    string
	fromPrev    bool
	prevMisses  int
	misses      int
	lastOK      string
	dedupKey    string
	outbound    map[string]any
	applyServer func(newHost string)
	rewriteURI  func(label string) string
	country     string
}

type failStats struct {
	passedBase   atomic.Int64
	proxy502     atomic.Int64
	tlsErr       atomic.Int64
	timeoutErr   atomic.Int64
	eofResetErr  atomic.Int64
	badStatusErr atomic.Int64
	otherErr     atomic.Int64
}

func (s *failStats) recordErr(err error) {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		s.timeoutErr.Add(1)
	case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "handshake") || strings.Contains(msg, "unrecognized name"):
		s.tlsErr.Add(1)
	case strings.Contains(msg, "eof") || strings.Contains(msg, "reset") || strings.Contains(msg, "broken pipe"):
		s.eofResetErr.Add(1)
	default:
		s.otherErr.Add(1)
	}
}

type config struct {
	singBoxBin        string
	sourcesFile       string
	outFile           string
	outB64File        string
	stateFile         string
	targetSNI         string
	testTargetSNI     bool
	resolveToIP       bool
	allowInsecure     bool
	maxMisses         int
	keepGraceInOutput bool
	testURL           string
	checkYouTube      bool
	ytTestURL         string
	maxTest           int
	proxyTimeout      time.Duration
	retryTimeout      time.Duration
	ytTimeout         time.Duration
	ipinfoToken       string
}

func main() {
	startTime := time.Now()
	proxySec := envInt("PROXY_TIMEOUT_SEC", defaultProxySec)
	if proxySec <= 0 {
		proxySec = defaultProxySec
	}
	retrySec := envInt("RETRY_TIMEOUT_SEC", defaultRetrySec)
	if retrySec <= 0 {
		retrySec = defaultRetrySec
	}
	ytSec := envInt("YT_TIMEOUT_SEC", defaultYTSec)
	if ytSec <= 0 {
		ytSec = defaultYTSec
	}
	maxMisses := envInt("MAX_MISSES", 3)
	if maxMisses < 1 {
		maxMisses = 1
	}

	cfg := config{
		singBoxBin:        envStr("SINGBOX_BIN", "sing-box"),
		sourcesFile:       envStr("SOURCES_FILE", "sources.txt"),
		outFile:           envStr("OUT_FILE", defaultOutFile),
		outB64File:        envStr("OUT_B64_FILE", defaultOutB64),
		stateFile:         envStr("STATE_FILE", defaultStateFile),
		targetSNI:         envStr("TARGET_SNI", defaultTargetSNI),
		testTargetSNI:     envBool("TEST_TARGET_SNI", true),
		resolveToIP:       envBool("RESOLVE_TO_IP", true),
		allowInsecure:     envBool("ALLOW_INSECURE", true),
		maxMisses:         maxMisses,
		keepGraceInOutput: envBool("KEEP_GRACE_IN_OUTPUT", true),
		testURL:           envStr("TEST_URL", defaultTestURL),
		checkYouTube:      envBool("CHECK_YOUTUBE", true),
		ytTestURL:         envStr("YT_TEST_URL", defaultYTTestURL),
		maxTest:           envInt("MAX_TEST", defaultMaxTest),
		proxyTimeout:      time.Duration(proxySec) * time.Second,
		retryTimeout:      time.Duration(retrySec) * time.Second,
		ytTimeout:         time.Duration(ytSec) * time.Second,
		ipinfoToken:       strings.TrimSpace(os.Getenv("IPINFO_TOKEN")),
	}

	sources, err := loadSources(cfg.sourcesFile)
	if err != nil || len(sources) == 0 {
		fmt.Fprintf(os.Stderr, "failed to load sources from %s: %v\n", cfg.sourcesFile, err)
		os.Exit(1)
	}
	fmt.Printf("Loaded %d feeds | out=%s | state=%s | resolveToIP=%v | testTargetSNI=%v | insecure=%v | outSNI=%s | maxMisses=%d | checkYT=%v\n",
		len(sources), cfg.outFile, cfg.stateFile, cfg.resolveToIP, cfg.testTargetSNI, cfg.allowInsecure, cfg.targetSNI, cfg.maxMisses, cfg.checkYouTube)

	seeds := loadPrevSeeds(cfg.stateFile, cfg.outFile)
	fmt.Printf("Loaded %d tracked old HY2 URI(s) from state/output files\n", len(seeds))

	t := time.Now()
	rawURIs := fetchAllSources(sources)
	fmt.Printf("Fetched %d raw hysteria2/hy2 URI lines in %s\n", len(rawURIs), time.Since(t).Round(time.Millisecond))

	t = time.Now()
	prevNodes, newNodes, obfsCount, drops := parseAndDedup(seeds, rawURIs, cfg)
	fmt.Printf("Parsed %d unique HY2-TLS configs (old=%d, new=%d | salamander_obfs=%d) in %s\n",
		len(prevNodes)+len(newNodes), len(prevNodes), len(newNodes), obfsCount, time.Since(t).Round(time.Millisecond))
	if len(drops) > 0 {
		fmt.Printf("Parser drops -> %s\n", formatSortedCounts(drops))
	}

	if len(prevNodes) == 0 && len(newNodes) == 0 {
		if err := writeOutputsAndState(nil, nil, cfg, ""); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
			os.Exit(1)
		}
		return
	}

	newCandidates := newNodes
	if cfg.maxTest > 0 {
		rand.Shuffle(len(newCandidates), func(i, j int) {
			newCandidates[i], newCandidates[j] = newCandidates[j], newCandidates[i]
		})
		newLimit := cfg.maxTest - len(prevNodes)
		if newLimit < 0 {
			newLimit = 0
		}
		if len(newCandidates) > newLimit {
			newCandidates = newCandidates[:newLimit]
		}
	}

	candidates := make([]*hy2Node, 0, len(prevNodes)+len(newCandidates))
	candidates = append(candidates, prevNodes...)
	candidates = append(candidates, newCandidates...)

	t = time.Now()
	stats := &failStats{}
	ytStats := &failStats{}
	working := testAllBatches(candidates, cfg, defaultBatchSize, batchConcurrency, cfg.proxyTimeout, stats, ytStats)

	passedMap := make(map[string]bool, len(working))
	prevPassed := 0
	newPassed := 0
	for _, n := range working {
		passedMap[n.dedupKey] = true
		if n.fromPrev {
			prevPassed++
		} else {
			newPassed++
		}
	}

	var failedPrev []*hy2Node
	for _, n := range prevNodes {
		if !passedMap[n.dedupKey] {
			failedPrev = append(failedPrev, n)
		}
	}

	fmt.Printf("Pass 1 working: %d/%d (base204=%d | old passed=%d/%d, new passed=%d/%d) in %s\n",
		len(working), len(candidates), stats.passedBase.Load(), prevPassed, len(prevNodes), newPassed, len(newCandidates),
		time.Since(t).Round(time.Millisecond))
	fmt.Printf("Pass 1 base204 failures -> proxy_502=%d | timeout=%d | eof/reset=%d | tls=%d | bad_status=%d | other=%d\n",
		stats.proxy502.Load(), stats.timeoutErr.Load(), stats.eofResetErr.Load(), stats.tlsErr.Load(), stats.badStatusErr.Load(), stats.otherErr.Load())
	if cfg.checkYouTube {
		fmt.Printf("Pass 1 youtube failures -> proxy_502=%d | timeout=%d | eof/reset=%d | tls=%d | bad_status=%d | other=%d\n",
			ytStats.proxy502.Load(), ytStats.timeoutErr.Load(), ytStats.eofResetErr.Load(), ytStats.tlsErr.Load(), ytStats.badStatusErr.Load(), ytStats.otherErr.Load())
	}

	prevRescued := 0
	if len(failedPrev) > 0 {
		t = time.Now()
		fmt.Printf("Retrying %d failed old HY2 config(s) with %s timeout (batch=%d, conc=%d)...\n",
			len(failedPrev), cfg.retryTimeout, retryBatchSize, retryConcurrency)
		retryStats := &failStats{}
		retryYTStats := &failStats{}
		rescued := testAllBatches(failedPrev, cfg, retryBatchSize, retryConcurrency, cfg.retryTimeout, retryStats, retryYTStats)
		for _, n := range rescued {
			if !passedMap[n.dedupKey] {
				passedMap[n.dedupKey] = true
				working = append(working, n)
				prevRescued++
			}
		}
		fmt.Printf("Retry result: rescued=%d/%d (base204=%d) in %s | base_fail(502=%d, to=%d, eof=%d, tls=%d, st=%d, oth=%d) | yt_fail(502=%d, to=%d, eof=%d, tls=%d, st=%d, oth=%d)\n",
			prevRescued, len(failedPrev), retryStats.passedBase.Load(), time.Since(t).Round(time.Millisecond),
			retryStats.proxy502.Load(), retryStats.timeoutErr.Load(), retryStats.eofResetErr.Load(), retryStats.tlsErr.Load(), retryStats.badStatusErr.Load(), retryStats.otherErr.Load(),
			retryYTStats.proxy502.Load(), retryYTStats.timeoutErr.Load(), retryYTStats.eofResetErr.Load(), retryYTStats.tlsErr.Load(), retryYTStats.badStatusErr.Load(), retryYTStats.otherErr.Load())
	}

	nowISO := time.Now().UTC().Format(time.RFC3339)
	var graceNodes []*hy2Node
	permRemoved := 0

	for _, n := range working {
		n.misses = 0
		n.lastOK = nowISO
	}
	for _, n := range prevNodes {
		if passedMap[n.dedupKey] {
			continue
		}
		n.misses = n.prevMisses + 1
		if n.misses < cfg.maxMisses {
			graceNodes = append(graceNodes, n)
		} else {
			permRemoved++
		}
	}

	stateNodes := make([]*hy2Node, 0, len(working)+len(graceNodes))
	stateNodes = append(stateNodes, working...)
	stateNodes = append(stateNodes, graceNodes...)

	outputNodes := make([]*hy2Node, 0, len(working)+len(graceNodes))
	outputNodes = append(outputNodes, working...)
	if cfg.keepGraceInOutput {
		outputNodes = append(outputNodes, graceNodes...)
	}

	ipv4Count, ipv6Count, domainCount, finalObfs := 0, 0, 0, 0
	for _, n := range outputNodes {
		if n.obfsType != "" {
			finalObfs++
		}
		if ip := net.ParseIP(n.host); ip != nil {
			if ip.To4() != nil {
				ipv4Count++
			} else {
				ipv6Count++
			}
		} else {
			domainCount++
		}
	}
	fmt.Printf("Retention summary -> old passed: %d | grace kept: %d | permanently removed: %d | new added: %d | saved: %d | tracked state: %d\n",
		prevPassed+prevRescued, len(graceNodes), permRemoved, newPassed, len(outputNodes), len(stateNodes))
	fmt.Printf("Final breakdown -> salamander_obfs=%d | addr(ipv4=%d, ipv6=%d, domain=%d)\n",
		finalObfs, ipv4Count, ipv6Count, domainCount)

	if len(stateNodes) > 0 {
		var needLookup []*hy2Node
		for _, n := range stateNodes {
			if n.country == "" || n.country == "UN" {
				needLookup = append(needLookup, n)
			}
		}
		if len(needLookup) > 0 {
			t = time.Now()
			fmt.Printf("Resolving country codes for %d HY2 config(s) (reusing %d cached)...\n",
				len(needLookup), len(stateNodes)-len(needLookup))
			resolveCountries(needLookup, cfg.ipinfoToken)
			fmt.Printf("Country lookup completed in %s\n", time.Since(t).Round(time.Millisecond))
		}
		sortNodes(outputNodes)
		sortNodes(stateNodes)
	}

	if err := writeOutputsAndState(outputNodes, stateNodes, cfg, nowISO); err != nil {
		fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Saved %s, %s, and %s | total runtime: %s\n",
		cfg.outFile, cfg.outB64File, cfg.stateFile, time.Since(startTime).Round(time.Millisecond))
}

func sortNodes(nodes []*hy2Node) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].country != nodes[j].country {
			return nodes[i].country < nodes[j].country
		}
		if (nodes[i].obfsType != "") != (nodes[j].obfsType != "") {
			return nodes[i].obfsType != ""
		}
		if nodes[i].host != nodes[j].host {
			return nodes[i].host < nodes[j].host
		}
		return nodes[i].port < nodes[j].port
	})
}

func formatSortedCounts(m map[string]int) string {
	type kv struct {
		k string
		v int
	}
	rows := make([]kv, 0, len(m))
	for k, v := range m {
		if v > 0 {
			rows = append(rows, kv{k, v})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].v != rows[j].v {
			return rows[i].v > rows[j].v
		}
		return rows[i].k < rows[j].k
	})
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, fmt.Sprintf("%s=%d", r.k, r.v))
	}
	return strings.Join(parts, ", ")
}

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func normalizeDomainKey(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsPrivate() &&
		!ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

func isValidHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, " \t\r\n/\\")
}

func parsePort(p string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(p))
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

func extractFirstPort(raw string) (int, bool) {
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.Index(part, "-"); idx > 0 {
			part = strings.TrimSpace(part[:idx])
		}
		if p, ok := parsePort(part); ok {
			return p, true
		}
	}
	return 0, false
}

func queryGetFold(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			return v
		}
	}
	for _, wanted := range keys {
		for k, vals := range q {
			if strings.EqualFold(k, wanted) && len(vals) > 0 {
				if v := strings.TrimSpace(vals[0]); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func resolveTestSNI(origSNI, serverHost, targetSNI string, useTarget bool) string {
	if useTarget {
		return targetSNI
	}
	origSNI = strings.TrimSpace(origSNI)
	if origSNI != "" && !strings.ContainsAny(origSNI, " \t\r\n") {
		return origSNI
	}
	if net.ParseIP(serverHost) == nil {
		return serverHost
	}
	return ""
}

func lastLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	return fallback
}

func loadSources(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out, nil
}

func loadPrevSeeds(statePath, prevPath string) []prevSeed {
	var seeds []prevSeed
	if strings.TrimSpace(statePath) != "" {
		if data, err := os.ReadFile(statePath); err == nil {
			var entries []stateEntry
			if err := json.Unmarshal(data, &entries); err == nil {
				for _, e := range entries {
					uri := strings.TrimSpace(e.URI)
					if uri == "" {
						continue
					}
					misses := e.Misses
					if misses < 0 {
						misses = 0
					}
					seeds = append(seeds, prevSeed{
						uri:     uri,
						misses:  misses,
						lastOK:  strings.TrimSpace(e.LastOK),
						country: strings.ToUpper(strings.TrimSpace(e.Country)),
					})
				}
			} else {
				fmt.Printf("  [warn] failed parsing %s: %v\n", statePath, err)
			}
		} else if !os.IsNotExist(err) {
			fmt.Printf("  [warn] failed reading %s: %v\n", statePath, err)
		}
	}

	if strings.TrimSpace(prevPath) != "" {
		if data, err := os.ReadFile(prevPath); err == nil {
			for _, u := range extractHY2URIs(string(data)) {
				seeds = append(seeds, prevSeed{uri: u})
			}
		} else if !os.IsNotExist(err) {
			fmt.Printf("  [warn] failed reading %s: %v\n", prevPath, err)
		}
	}
	return seeds
}

func fetchAllSources(sources []string) []string {
	client := &http.Client{Timeout: fetchTimeout}
	sem := make(chan struct{}, 24)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all []string

	for _, src := range sources {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			req, err := http.NewRequest(http.MethodGet, rawURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "hy2-tls-tester/1.0")
			resp, err := client.Do(req)
			if err != nil {
				fmt.Printf("  [skip] %s (%v)\n", rawURL, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				fmt.Printf("  [skip] %s (HTTP %d)\n", rawURL, resp.StatusCode)
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
			if err != nil {
				return
			}
			uris := extractHY2URIs(string(body))
			if len(uris) > 0 {
				fmt.Printf("  [ok]   %s -> %d HY2 URIs\n", rawURL, len(uris))
			}
			mu.Lock()
			all = append(all, uris...)
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	return all
}

func extractHY2URIs(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	if uris := scanHY2Lines(body); len(uris) > 0 {
		return uris
	}
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, body)
	if decoded, err := decodeBase64Flexible(compact); err == nil {
		return scanHY2Lines(string(decoded))
	}
	return nil
}

func scanHY2Lines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "hysteria2://") || strings.HasPrefix(lower, "hy2://") {
			out = append(out, line)
		}
	}
	return out
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseAndDedup(seeds []prevSeed, newLines []string, cfg config) ([]*hy2Node, []*hy2Node, int, map[string]int) {
	preSeen := make(map[string]bool)
	drops := make(map[string]int)
	var rawPrev, rawNew []*hy2Node

	for _, s := range seeds {
		n, _ := parseHY2(s.uri, cfg)
		if n == nil || !isValidHost(n.host) {
			continue
		}
		if preSeen[n.dedupKey] {
			continue
		}
		preSeen[n.dedupKey] = true
		n.fromPrev = true
		n.prevMisses = s.misses
		n.lastOK = s.lastOK
		if len(s.country) == 2 {
			n.country = s.country
		}
		rawPrev = append(rawPrev, n)
	}

	for _, line := range newLines {
		n, reason := parseHY2(line, cfg)
		if n == nil {
			if reason != "" {
				drops[reason]++
			}
			continue
		}
		if !isValidHost(n.host) {
			drops["bad_fields"]++
			continue
		}
		if preSeen[n.dedupKey] {
			drops["duplicate"]++
			continue
		}
		preSeen[n.dedupKey] = true
		rawNew = append(rawNew, n)
	}

	if cfg.resolveToIP {
		domainSet := make(map[string]bool)
		var domains []string
		collect := func(list []*hy2Node) {
			for _, n := range list {
				if net.ParseIP(n.host) == nil {
					key := normalizeDomainKey(n.host)
					if !domainSet[key] {
						domainSet[key] = true
						domains = append(domains, key)
					}
				}
			}
		}
		collect(rawPrev)
		collect(rawNew)

		if len(domains) > 0 {
			dt := time.Now()
			ipMap := resolveDomainsToIP(domains)
			convertedPrev, failedPrev, convertedNew, failedNew := 0, 0, 0, 0

			applyList := func(list []*hy2Node, isPrev bool) []*hy2Node {
				out := make([]*hy2Node, 0, len(list))
				for _, n := range list {
					if net.ParseIP(n.host) != nil {
						out = append(out, n)
						continue
					}
					ip := ipMap[normalizeDomainKey(n.host)]
					if ip == "" {
						if isPrev {
							failedPrev++
							drops["dns_fail_old"]++
						} else {
							failedNew++
							drops["dns_fail"]++
						}
						continue
					}
					n.applyServer(ip)
					if isPrev {
						convertedPrev++
					} else {
						convertedNew++
					}
					out = append(out, n)
				}
				return out
			}

			rawPrev = applyList(rawPrev, true)
			rawNew = applyList(rawNew, false)
			fmt.Printf("Domain -> IP resolution: %d/%d unique domains resolved in %s (converted old=%d, new=%d | dropped dns_fail old=%d, new=%d)\n",
				len(ipMap), len(domains), time.Since(dt).Round(time.Millisecond),
				convertedPrev, convertedNew, failedPrev, failedNew)
		}
	}

	// Final dedup on resolved IP so old IPs and newly resolved domains merge cleanly.
	seen := make(map[string]bool)
	obfsCount := 0
	var prevNodes, newNodes []*hy2Node

	for _, n := range rawPrev {
		if seen[n.dedupKey] {
			continue
		}
		seen[n.dedupKey] = true
		if n.obfsType != "" {
			obfsCount++
		}
		prevNodes = append(prevNodes, n)
	}
	for _, n := range rawNew {
		if seen[n.dedupKey] {
			drops["duplicate_ip"]++
			continue
		}
		seen[n.dedupKey] = true
		if n.obfsType != "" {
			obfsCount++
		}
		newNodes = append(newNodes, n)
	}

	return prevNodes, newNodes, obfsCount, drops
}

func parseHY2(raw string, cfg config) (*hy2Node, string) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "bad_fields"
	}
	var auth string
	if u.User != nil {
		auth = u.User.Username()
		if p, hasColon := u.User.Password(); hasColon {
			auth = auth + ":" + p
		}
	}
	host := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	if auth == "" || !isValidHost(host) {
		return nil, "bad_fields"
	}
	if parsed := net.ParseIP(host); parsed != nil && !isPublicIP(parsed) {
		return nil, "bad_fields"
	}

	q := u.Query()
	var port int
	if pStr := strings.TrimSpace(u.Port()); pStr != "" {
		var ok bool
		port, ok = parsePort(pStr)
		if !ok {
			return nil, "bad_fields"
		}
	} else if mport := queryGetFold(q, "mport", "ports"); mport != "" {
		var ok bool
		port, ok = extractFirstPort(mport)
		if !ok {
			return nil, "bad_fields"
		}
	} else {
		port = 443
	}

	obfs := strings.ToLower(queryGetFold(q, "obfs"))
	obfsPass := ""
	if obfs == "none" {
		obfs = ""
	}
	if obfs != "" {
		if obfs != "salamander" {
			return nil, "bad_obfs"
		}
		obfsPass = queryGetFold(q, "obfs-password", "obfs_password")
		if obfsPass == "" {
			return nil, "bad_obfs"
		}
	}

	origSNI := queryGetFold(q, "sni", "peer")
	testSNI := resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI)

	tlsObj := map[string]any{
		"enabled":  true,
		"insecure": cfg.allowInsecure,
		"alpn":     []string{"h3"},
	}
	if testSNI != "" {
		tlsObj["server_name"] = testSNI
	}

	ob := map[string]any{
		"type":        "hysteria2",
		"server":      host,
		"server_port": port,
		"password":    auth,
		"tls":         tlsObj,
	}
	if obfs == "salamander" {
		ob["obfs"] = map[string]any{
			"type":     "salamander",
			"password": obfsPass,
		}
	}

	outQ := url.Values{}
	outQ.Set("sni", cfg.targetSNI)
	if cfg.allowInsecure {
		outQ.Set("insecure", "1")
	} else {
		outQ.Set("insecure", "0")
	}
	outQ.Set("alpn", "h3")
	if obfs == "salamander" {
		outQ.Set("obfs", "salamander")
		outQ.Set("obfs-password", obfsPass)
	}

	outURL := url.URL{
		Scheme:   "hysteria2",
		User:     u.User,
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		Path:     "/",
		RawQuery: outQ.Encode(),
	}

	n := &hy2Node{
		host:     host,
		port:     port,
		obfsType: obfs,
		outbound: ob,
	}
	n.applyServer = func(newHost string) {
		n.host = newHost
		n.outbound["server"] = newHost
		outURL.Host = net.JoinHostPort(newHost, strconv.Itoa(port))
		n.dedupKey = fmt.Sprintf("hysteria2|%s|%d|%s|%s|%s",
			strings.ToLower(newHost), port, auth, obfs, obfsPass)
	}
	n.rewriteURI = func(label string) string {
		c := outURL
		c.Fragment = label
		return c.String()
	}
	n.applyServer(host)
	return n, ""
}

func resolveDomainsToIP(domains []string) map[string]string {
	out := make(map[string]string, len(domains))
	if len(domains) == 0 {
		return out
	}

	cfResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: dnsTimeout}
			return d.DialContext(ctx, "udp", "1.1.1.1:53")
		},
	}
	googleResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: dnsTimeout}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, dnsConcurrency)

	for _, d := range domains {
		wg.Add(1)
		go func(domain string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ip := lookupBestIP(domain, net.DefaultResolver)
			if ip == "" {
				ip = lookupBestIP(domain, cfResolver)
			}
			if ip == "" {
				ip = lookupBestIP(domain, googleResolver)
			}
			if ip != "" {
				mu.Lock()
				out[normalizeDomainKey(domain)] = ip
				mu.Unlock()
			}
		}(d)
	}
	wg.Wait()
	return out
}

func lookupBestIP(host string, resolver *net.Resolver) string {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	var v4, v6 []string
	for _, ip := range ips {
		if !isPublicIP(ip.IP) {
			continue
		}
		if ip4 := ip.IP.To4(); ip4 != nil {
			v4 = append(v4, ip4.String())
		} else {
			v6 = append(v6, ip.IP.String())
		}
	}
	if len(v4) > 0 {
		sort.Strings(v4)
		return v4[0]
	}
	if len(v6) > 0 {
		sort.Strings(v6)
		return v6[0]
	}
	return ""
}

func testAllBatches(nodes []*hy2Node, cfg config, batchSize, concurrency int, timeout time.Duration, baseStats, ytStats *failStats) []*hy2Node {
	var batches [][]*hy2Node
	for i := 0; i < len(nodes); i += batchSize {
		end := i + batchSize
		if end > len(nodes) {
			end = len(nodes)
		}
		batches = append(batches, nodes[i:end])
	}

	portSlots := make(chan int, portSlotCount)
	for i := 0; i < portSlotCount; i++ {
		portSlots <- i
	}

	var working []*hy2Node
	var mu sync.Mutex
	var tested atomic.Int64
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)

	for idx, batch := range batches {
		wg.Add(1)
		go func(bIdx int, items []*hy2Node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			slot := <-portSlots
			defer func() { portSlots <- slot }()

			portStart := baseListenPort + slot*portStride
			passed := runBatch(bIdx, len(batches), items, portStart, cfg, timeout, baseStats, ytStats)
			done := tested.Add(int64(len(items)))
			fmt.Printf("Progress: %d/%d tested | batch passed: %d\n", done, len(nodes), len(passed))

			if len(passed) > 0 {
				mu.Lock()
				working = append(working, passed...)
				mu.Unlock()
			}
		}(idx, batch)
	}
	wg.Wait()
	return working
}

func runBatch(batchIdx, totalBatches int, items []*hy2Node, portStart int, cfg config, timeout time.Duration, baseStats, ytStats *failStats) []*hy2Node {
	valid, dropped := filterValidConfigs(items, portStart, cfg.singBoxBin)
	if dropped > 0 {
		fmt.Printf("  [batch %d/%d] dropped %d invalid config(s) via sing-box check\n", batchIdx+1, totalBatches, dropped)
	}
	if len(valid) == 0 {
		return nil
	}
	return execValidatedGroup(batchIdx, totalBatches, valid, portStart, cfg, timeout, baseStats, ytStats, 0)
}

func execValidatedGroup(batchIdx, totalBatches int, items []*hy2Node, portStart int, cfg config, timeout time.Duration, baseStats, ytStats *failStats, depth int) []*hy2Node {
	if len(items) == 0 {
		return nil
	}
	passed, started, errMsg := runSingBoxGroup(items, portStart, cfg, timeout, baseStats, ytStats)
	if started {
		return passed
	}
	fmt.Printf("  [batch %d/%d] runtime start failed (%d nodes): %s\n", batchIdx+1, totalBatches, len(items), errMsg)
	if len(items) <= 15 || depth >= 2 {
		return nil
	}
	mid := len(items) / 2
	left := execValidatedGroup(batchIdx, totalBatches, items[:mid], portStart, cfg, timeout, baseStats, ytStats, depth+1)
	right := execValidatedGroup(batchIdx, totalBatches, items[mid:], portStart+mid, cfg, timeout, baseStats, ytStats, depth+1)
	return append(left, right...)
}

func filterValidConfigs(items []*hy2Node, portStart int, bin string) ([]*hy2Node, int) {
	if len(items) == 0 {
		return nil, 0
	}
	if ok, _ := singBoxCheck(items, portStart, bin); ok {
		return items, 0
	}
	if len(items) == 1 {
		return nil, 1
	}
	mid := len(items) / 2
	left, ld := filterValidConfigs(items[:mid], portStart, bin)
	right, rd := filterValidConfigs(items[mid:], portStart+mid, bin)
	return append(left, right...), ld + rd
}

func singBoxCheck(items []*hy2Node, portStart int, bin string) (bool, string) {
	rawJSON, err := buildSingBoxConfig(items, portStart)
	if err != nil {
		return false, err.Error()
	}
	tmpPath, err := writeTempConfig(rawJSON)
	if err != nil {
		return false, err.Error()
	}
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "check", "-c", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return false, lastLine(stderr.String(), err.Error())
	}
	return true, ""
}

func buildSingBoxConfig(items []*hy2Node, portStart int) ([]byte, error) {
	inbounds := make([]map[string]any, 0, len(items))
	outbounds := make([]map[string]any, 0, len(items)+1)
	rules := make([]map[string]any, 0, len(items))

	for i, item := range items {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": portStart + i,
		})
		obCopy := make(map[string]any, len(item.outbound)+1)
		for k, v := range item.outbound {
			obCopy[k] = v
		}
		obCopy["tag"] = outTag
		outbounds = append(outbounds, obCopy)
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": outTag,
		})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	sbCfg := map[string]any{
		"log": map[string]any{"level": "fatal"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "udp", "tag": "dns-direct", "server": "1.1.1.1"},
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"rules":                   rules,
			"final":                   "direct",
		},
	}
	return json.Marshal(sbCfg)
}

func writeTempConfig(rawJSON []byte) (string, error) {
	tmp, err := os.CreateTemp("", "singbox-hy2-*.json")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(rawJSON); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func runSingBoxGroup(items []*hy2Node, portStart int, cfg config, timeout time.Duration, baseStats, ytStats *failStats) ([]*hy2Node, bool, string) {
	if len(items) == 0 {
		return nil, true, ""
	}
	rawJSON, err := buildSingBoxConfig(items, portStart)
	if err != nil {
		return nil, false, err.Error()
	}
	tmpPath, err := writeTempConfig(rawJSON)
	if err != nil {
		return nil, false, err.Error()
	}
	defer os.Remove(tmpPath)

	cmd := exec.Command(cfg.singBoxBin, "run", "-c", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, false, err.Error()
	}

	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-exited
	}()

	firstAddr := fmt.Sprintf("127.0.0.1:%d", portStart)
	lastAddr := fmt.Sprintf("127.0.0.1:%d", portStart+len(items)-1)
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			fallback := "process exited early"
			if waitErr != nil {
				fallback = waitErr.Error()
			}
			return nil, false, lastLine(stderr.String(), fallback)
		default:
		}
		c1, err1 := net.DialTimeout("tcp", firstAddr, 80*time.Millisecond)
		if err1 == nil {
			c1.Close()
			if firstAddr == lastAddr {
				ready = true
				break
			}
			c2, err2 := net.DialTimeout("tcp", lastAddr, 80*time.Millisecond)
			if err2 == nil {
				c2.Close()
				ready = true
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		return nil, false, "timed out waiting for local listener ports"
	}

	var passed []*hy2Node
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, item := range items {
		wg.Add(1)
		go func(idx int, n *hy2Node) {
			defer wg.Done()
			if !checkConfigWorks(portStart+idx, cfg, timeout, baseStats, ytStats) {
				return
			}
			mu.Lock()
			passed = append(passed, n)
			mu.Unlock()
		}(i, item)
	}
	wg.Wait()
	return passed, true, ""
}

func checkConfigWorks(localPort int, cfg config, timeout time.Duration, baseStats, ytStats *failStats) bool {
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", localPort))
	if err != nil {
		baseStats.otherErr.Add(1)
		return false
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.testURL, nil)
	if err != nil {
		baseStats.otherErr.Add(1)
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		baseStats.recordErr(err)
		return false
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusBadGateway {
		baseStats.proxy502.Add(1)
		return false
	}
	if resp.StatusCode != http.StatusNoContent {
		baseStats.badStatusErr.Add(1)
		return false
	}
	baseStats.passedBase.Add(1)

	if !cfg.checkYouTube {
		return true
	}

	ytCtx, ytCancel := context.WithTimeout(context.Background(), cfg.ytTimeout)
	defer ytCancel()
	ytReq, err := http.NewRequestWithContext(ytCtx, http.MethodGet, cfg.ytTestURL, nil)
	if err != nil {
		ytStats.otherErr.Add(1)
		return false
	}
	ytReq.Header.Set("User-Agent", ytUserAgent)
	ytResp, err := client.Do(ytReq)
	if err != nil {
		ytStats.recordErr(err)
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(ytResp.Body, 4096))
	ytResp.Body.Close()

	if ytResp.StatusCode == http.StatusBadGateway {
		ytStats.proxy502.Add(1)
		return false
	}
	ytOK := ytResp.StatusCode == http.StatusNoContent
	if !strings.Contains(strings.ToLower(cfg.ytTestURL), "generate_204") {
		ytOK = ytResp.StatusCode >= 200 && ytResp.StatusCode < 300
	}
	if !ytOK {
		ytStats.badStatusErr.Add(1)
		return false
	}
	return true
}

func resolveCountries(nodes []*hy2Node, ipinfoToken string) {
	uniqueHosts := make(map[string]string)
	var hosts []string
	for _, n := range nodes {
		if _, exists := uniqueHosts[n.host]; !exists {
			uniqueHosts[n.host] = ""
			hosts = append(hosts, n.host)
		}
	}

	var hostMu sync.Mutex
	var hostWG sync.WaitGroup
	hostSem := make(chan struct{}, 25)
	for _, h := range hosts {
		hostWG.Add(1)
		go func(host string) {
			defer hostWG.Done()
			hostSem <- struct{}{}
			defer func() { <-hostSem }()
			ip := resolveIP(host)
			hostMu.Lock()
			uniqueHosts[host] = ip
			hostMu.Unlock()
		}(h)
	}
	hostWG.Wait()

	byIP := make(map[string][]*hy2Node)
	var ips []string
	for _, n := range nodes {
		ip := uniqueHosts[n.host]
		if ip == "" {
			n.country = "UN"
			continue
		}
		if _, exists := byIP[ip]; !exists {
			ips = append(ips, ip)
		}
		byIP[ip] = append(byIP[ip], n)
	}

	client := &http.Client{Timeout: 8 * time.Second}
	results := make(map[string]string, len(ips))
	var pendingBatch []string

	if ipinfoToken != "" {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 20)
		for _, ip := range ips {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				cc := lookupIPInfo(client, addr, ipinfoToken)
				mu.Lock()
				if cc != "" {
					results[addr] = cc
				} else {
					pendingBatch = append(pendingBatch, addr)
				}
				mu.Unlock()
			}(ip)
		}
		wg.Wait()
	} else {
		pendingBatch = ips
	}

	for i := 0; i < len(pendingBatch); i += 100 {
		end := i + 100
		if end > len(pendingBatch) {
			end = len(pendingBatch)
		}
		for ip, cc := range lookupIPAPIBatch(client, pendingBatch[i:end]) {
			results[ip] = cc
		}
	}

	for ip, group := range byIP {
		cc := results[ip]
		if cc == "" {
			cc = "UN"
		}
		for _, n := range group {
			n.country = cc
		}
	}
}

func resolveIP(host string) string {
	if parsed := net.ParseIP(host); parsed != nil {
		return parsed.String()
	}
	return lookupBestIP(host, net.DefaultResolver)
}

func lookupIPInfo(client *http.Client, ip, ipinfoToken string) string {
	endpoint := fmt.Sprintf("https://api.ipinfo.io/lite/%s?token=%s", url.PathEscape(ip), url.QueryEscape(ipinfoToken))
	resp, err := client.Get(endpoint)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var res struct {
		CountryCode string `json:"country_code"`
	}
	if json.NewDecoder(resp.Body).Decode(&res) == nil && len(res.CountryCode) == 2 {
		return strings.ToUpper(res.CountryCode)
	}
	return ""
}

func lookupIPAPIBatch(client *http.Client, ips []string) map[string]string {
	out := make(map[string]string, len(ips))
	payload, err := json.Marshal(ips)
	if err != nil {
		return out
	}
	resp, err := client.Post(
		"http://ip-api.com/batch?fields=status,query,countryCode",
		"application/json",
		strings.NewReader(string(payload)),
	)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out
	}
	var rows []struct {
		Status      string `json:"status"`
		Query       string `json:"query"`
		CountryCode string `json:"countryCode"`
	}
	if json.NewDecoder(resp.Body).Decode(&rows) != nil {
		return out
	}
	for _, r := range rows {
		if r.Status == "success" && len(r.CountryCode) == 2 {
			out[r.Query] = strings.ToUpper(r.CountryCode)
		}
	}
	return out
}

func writeOutputsAndState(outputNodes, stateNodes []*hy2Node, cfg config, checkTime string) error {
	if err := os.MkdirAll(filepath.Dir(cfg.outFile), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.outB64File), 0755); err != nil {
		return err
	}

	lines := make([]string, 0, len(outputNodes))
	counts := make(map[string]int)
	labelsByKey := make(map[string]string, len(outputNodes))

	for _, n := range outputNodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		counts[cc]++
		tag := "HY2-TLS"
		if n.obfsType != "" {
			tag = "HY2-TLS-OBFS"
		}
		label := fmt.Sprintf("%s %s %02d", cc, tag, counts[cc])
		labelsByKey[n.dedupKey] = label
		lines = append(lines, n.rewriteURI(label))
	}

	plain := strings.Join(lines, "\n")
	if len(lines) > 0 {
		plain += "\n"
	}
	if err := os.WriteFile(cfg.outFile, []byte(plain), 0644); err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(plain))
	if err := os.WriteFile(cfg.outB64File, []byte(b64), 0644); err != nil {
		return err
	}

	if strings.TrimSpace(cfg.stateFile) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(cfg.stateFile), 0755); err != nil {
		return err
	}
	entries := make([]stateEntry, 0, len(stateNodes))
	for _, n := range stateNodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		label := labelsByKey[n.dedupKey]
		if label == "" {
			label = fmt.Sprintf("%s HY2-TLS", cc)
		}
		entries = append(entries, stateEntry{
			URI:       n.rewriteURI(label),
			Country:   cc,
			Misses:    n.misses,
			LastOK:    n.lastOK,
			LastCheck: checkTime,
		})
	}
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(cfg.stateFile, raw, 0644)
}
