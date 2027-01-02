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
	defaultOutFile   = "v2ray-working.txt"
	defaultOutB64    = "v2ray-working-base64.txt"
	defaultStateFile = "working-state.json"
	defaultMaxTest   = 0 // 0 = test ALL unique V2Ray TLS configs
	defaultConc      = 40
	defaultRetryConc = 15
	fetchTimeout     = 15 * time.Second
	dnsTimeout       = 3 * time.Second
	dnsConcurrency   = 64
	defaultTCPSec    = 2
	defaultProxySec  = 6
	defaultRetrySec  = 10
	defaultYTSec     = 6
	maxFeedBytes     = 20 << 20 // 20 MiB per feed
	baseListenPort   = 20000
	maxSampleLogs    = 5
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

type node struct {
	proto       string
	host        string
	port        int
	id          string
	encryption  string
	alterID     int
	security    string
	transport   string
	headerType  string
	hostHeader  string
	path        string
	serviceName string
	grpcMode    string
	flow        string
	alpn        []string
	fp          string
	testSNI     string
	fromPrev    bool
	prevMisses  int
	misses      int
	lastOK      string
	dedupKey    string
	applyServer func(newHost string)
	rewriteURI  func(label string) string
	country     string
}

type failStats struct {
	passedBase   atomic.Int64
	tcpErr       atomic.Int64
	startErr     atomic.Int64
	proxy502     atomic.Int64
	tlsErr       atomic.Int64
	timeoutErr   atomic.Int64
	eofResetErr  atomic.Int64
	badStatusErr atomic.Int64
	otherErr     atomic.Int64

	sampleMu sync.Mutex
	samples  []string
}

func (s *failStats) addSample(stage, msg string) {
	msg = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " | "))
	if msg == "" {
		return
	}
	if len(msg) > 220 {
		msg = msg[:220] + "..."
	}
	entry := fmt.Sprintf("[%s] %s", stage, msg)
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	if len(s.samples) >= maxSampleLogs {
		return
	}
	for _, existing := range s.samples {
		if existing == entry {
			return
		}
	}
	s.samples = append(s.samples, entry)
}

func (s *failStats) record(stage string, err error, statusCode int, procLogs string) {
	parts := make([]string, 0, 2)
	if procLogs != "" {
		parts = append(parts, strings.ToLower(procLogs))
	}
	if err != nil {
		parts = append(parts, strings.ToLower(err.Error()))
	}
	combined := strings.Join(parts, " ")

	switch {
	case strings.Contains(combined, "x509") || strings.Contains(combined, "certificate") || strings.Contains(combined, "tls") || strings.Contains(combined, "handshake") || strings.Contains(combined, "record overflow"):
		s.tlsErr.Add(1)
	case strings.Contains(combined, "timeout") || strings.Contains(combined, "deadline exceeded"):
		s.timeoutErr.Add(1)
	case strings.Contains(combined, "eof") || strings.Contains(combined, "reset") || strings.Contains(combined, "refused") || strings.Contains(combined, "broken pipe") || strings.Contains(combined, "unreachable") || strings.Contains(combined, "closed"):
		s.eofResetErr.Add(1)
	case statusCode == http.StatusBadGateway:
		s.proxy502.Add(1)
	case statusCode > 0:
		s.badStatusErr.Add(1)
	default:
		s.otherErr.Add(1)
	}

	sample := lastLine(procLogs, "")
	if sample == "" && err != nil {
		sample = err.Error()
	}
	if sample == "" && statusCode > 0 {
		sample = fmt.Sprintf("HTTP %d", statusCode)
	}
	s.addSample(stage, sample)
}

func (s *failStats) snapshotSamples() []string {
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	out := make([]string, len(s.samples))
	copy(out, s.samples)
	return out
}

type countryLookupStats struct {
	ipinfoLiteOK atomic.Int64
	ipinfoStdOK  atomic.Int64
	ipapiOK      atomic.Int64
	sampleMu     sync.Mutex
	samples      []string
}

func (s *countryLookupStats) addSample(source, msg string) {
	msg = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " "))
	if len(msg) > 160 {
		msg = msg[:160] + "..."
	}
	entry := fmt.Sprintf("[%s] %s", source, msg)
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	if len(s.samples) >= maxSampleLogs {
		return
	}
	for _, existing := range s.samples {
		if existing == entry {
			return
		}
	}
	s.samples = append(s.samples, entry)
}

func (s *countryLookupStats) snapshotSamples() []string {
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	out := make([]string, len(s.samples))
	copy(out, s.samples)
	return out
}

func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 160))
	return strings.TrimSpace(string(b))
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
	onlyPort          int
	maxMisses         int
	keepGraceInOutput bool
	testURL           string
	checkYouTube      bool
	ytTestURL         string
	maxTest           int
	concurrency       int
	retryConcurrency  int
	tcpTimeout        time.Duration
	proxyTimeout      time.Duration
	retryTimeout      time.Duration
	ytTimeout         time.Duration
	ipinfoToken       string
}

func main() {
	startTime := time.Now()
	tcpSec := envInt("TCP_TIMEOUT_SEC", defaultTCPSec)
	if tcpSec <= 0 {
		tcpSec = defaultTCPSec
	}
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
	onlyPort := envInt("ONLY_PORT", 0)
	if onlyPort < 0 || onlyPort > 65535 {
		onlyPort = 0
	}
	conc := envInt("CONCURRENCY", defaultConc)
	if conc < 1 {
		conc = 1
	} else if conc > 100 {
		conc = 100
	}
	retryConc := envInt("RETRY_CONCURRENCY", defaultRetryConc)
	if retryConc < 1 {
		retryConc = 1
	} else if retryConc > 50 {
		retryConc = 50
	}

	cfg := config{
		singBoxBin:        envStr("SING_BOX_BIN", "sing-box"),
		sourcesFile:       envStr("SOURCES_FILE", "sources.txt"),
		outFile:           envStr("OUT_FILE", defaultOutFile),
		outB64File:        envStr("OUT_B64_FILE", defaultOutB64),
		stateFile:         envStr("STATE_FILE", defaultStateFile),
		targetSNI:         envStr("TARGET_SNI", defaultTargetSNI),
		testTargetSNI:     envBool("TEST_TARGET_SNI", true),
		resolveToIP:       envBool("RESOLVE_TO_IP", true),
		allowInsecure:     envBool("ALLOW_INSECURE", true),
		onlyPort:          onlyPort,
		maxMisses:         maxMisses,
		keepGraceInOutput: envBool("KEEP_GRACE_IN_OUTPUT", true),
		testURL:           envStr("TEST_URL", defaultTestURL),
		checkYouTube:      envBool("CHECK_YOUTUBE", true),
		ytTestURL:         envStr("YT_TEST_URL", defaultYTTestURL),
		maxTest:           envInt("MAX_TEST", defaultMaxTest),
		concurrency:       conc,
		retryConcurrency:  retryConc,
		tcpTimeout:        time.Duration(tcpSec) * time.Second,
		proxyTimeout:      time.Duration(proxySec) * time.Second,
		retryTimeout:      time.Duration(retrySec) * time.Second,
		ytTimeout:         time.Duration(ytSec) * time.Second,
		ipinfoToken:       strings.TrimSpace(os.Getenv("IPINFO_TOKEN")),
	}

	if _, err := exec.LookPath(cfg.singBoxBin); err != nil {
		fmt.Fprintf(os.Stderr, "sing-box core binary %q not found in PATH: %v\n", cfg.singBoxBin, err)
		os.Exit(1)
	}

	sources, err := loadSources(cfg.sourcesFile)
	if err != nil || len(sources) == 0 {
		fmt.Fprintf(os.Stderr, "failed to load sources from %s: %v\n", cfg.sourcesFile, err)
		os.Exit(1)
	}
	fmt.Printf("Core=%s | feeds=%d | out=%s | state=%s | conc=%d | onlyPort=%d | resolveToIP=%v | testTargetSNI=%v | allowInsecure=%v | outSNI=%s | maxMisses=%d | checkYT=%v\n",
		cfg.singBoxBin, len(sources), cfg.outFile, cfg.stateFile, cfg.concurrency, cfg.onlyPort, cfg.resolveToIP, cfg.testTargetSNI, cfg.allowInsecure, cfg.targetSNI, cfg.maxMisses, cfg.checkYouTube)

	seeds := loadPrevSeeds(cfg.stateFile, cfg.outFile)
	fmt.Printf("Loaded %d tracked old V2Ray URI(s) from state/output files\n", len(seeds))

	t := time.Now()
	rawURIs := fetchAllSources(sources)
	fmt.Printf("Fetched %d raw vless/vmess/trojan URI lines in %s\n", len(rawURIs), time.Since(t).Round(time.Millisecond))

	t = time.Now()
	prevNodes, newNodes, drops := parseAndDedup(seeds, rawURIs, cfg)
	fmt.Printf("Parsed %d unique V2Ray TLS configs (old=%d, new=%d) in %s\n",
		len(prevNodes)+len(newNodes), len(prevNodes), len(newNodes), time.Since(t).Round(time.Millisecond))
	if len(drops) > 0 {
		fmt.Printf("Parser drops -> %s\n", formatSortedCounts(drops))
	}

	if len(prevNodes) == 0 && len(newNodes) == 0 {
		if err := writeOutputsAndState(nil, nil, cfg, ""); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("WARNING: 0 V2Ray TLS configs parsed; %s is empty\n", cfg.outFile)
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

	candidates := make([]*node, 0, len(prevNodes)+len(newCandidates))
	candidates = append(candidates, prevNodes...)
	candidates = append(candidates, newCandidates...)

	t = time.Now()
	stats := &failStats{}
	ytStats := &failStats{}
	working := testAllNodes(candidates, cfg, cfg.concurrency, cfg.tcpTimeout, cfg.proxyTimeout, stats, ytStats)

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

	var failedPrev []*node
	for _, n := range prevNodes {
		if !passedMap[n.dedupKey] {
			failedPrev = append(failedPrev, n)
		}
	}

	fmt.Printf("Pass 1 working: %d/%d (base204=%d | old passed=%d/%d, new passed=%d/%d) in %s\n",
		len(working), len(candidates), stats.passedBase.Load(), prevPassed, len(prevNodes), newPassed, len(newCandidates),
		time.Since(t).Round(time.Millisecond))
	fmt.Printf("Pass 1 base204 failures -> tcp=%d | start=%d | proxy_502=%d | timeout=%d | eof/reset=%d | tls=%d | bad_status=%d | other=%d\n",
		stats.tcpErr.Load(), stats.startErr.Load(), stats.proxy502.Load(), stats.timeoutErr.Load(), stats.eofResetErr.Load(), stats.tlsErr.Load(), stats.badStatusErr.Load(), stats.otherErr.Load())
	if cfg.checkYouTube {
		fmt.Printf("Pass 1 youtube failures -> tcp=%d | start=%d | proxy_502=%d | timeout=%d | eof/reset=%d | tls=%d | bad_status=%d | other=%d\n",
			ytStats.tcpErr.Load(), ytStats.startErr.Load(), ytStats.proxy502.Load(), ytStats.timeoutErr.Load(), ytStats.eofResetErr.Load(), ytStats.tlsErr.Load(), ytStats.badStatusErr.Load(), ytStats.otherErr.Load())
	}
	for _, sample := range stats.snapshotSamples() {
		fmt.Printf("  [sample] %s\n", sample)
	}
	for _, sample := range ytStats.snapshotSamples() {
		fmt.Printf("  [sample] %s\n", sample)
	}

	prevRescued := 0
	if len(failedPrev) > 0 {
		t = time.Now()
		fmt.Printf("Retrying %d failed old V2Ray config(s) with %s timeout (conc=%d)...\n",
			len(failedPrev), cfg.retryTimeout, cfg.retryConcurrency)
		retryStats := &failStats{}
		retryYTStats := &failStats{}
		rescued := testAllNodes(failedPrev, cfg, cfg.retryConcurrency, cfg.tcpTimeout*2, cfg.retryTimeout, retryStats, retryYTStats)
		for _, n := range rescued {
			if !passedMap[n.dedupKey] {
				passedMap[n.dedupKey] = true
				working = append(working, n)
				prevRescued++
			}
		}
		fmt.Printf("Retry result: rescued=%d/%d (base204=%d) in %s | base_fail(tcp=%d, st=%d, 502=%d, to=%d, eof=%d, tls=%d, http=%d, oth=%d) | yt_fail(502=%d, to=%d, eof=%d, tls=%d, http=%d, oth=%d)\n",
			prevRescued, len(failedPrev), retryStats.passedBase.Load(), time.Since(t).Round(time.Millisecond),
			retryStats.tcpErr.Load(), retryStats.startErr.Load(), retryStats.proxy502.Load(), retryStats.timeoutErr.Load(), retryStats.eofResetErr.Load(), retryStats.tlsErr.Load(), retryStats.badStatusErr.Load(), retryStats.otherErr.Load(),
			retryYTStats.proxy502.Load(), retryYTStats.timeoutErr.Load(), retryYTStats.eofResetErr.Load(), retryYTStats.tlsErr.Load(), retryYTStats.badStatusErr.Load(), retryYTStats.otherErr.Load())
	}

	nowISO := time.Now().UTC().Format(time.RFC3339)
	var graceNodes []*node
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

	stateNodes := make([]*node, 0, len(working)+len(graceNodes))
	stateNodes = append(stateNodes, working...)
	stateNodes = append(stateNodes, graceNodes...)

	outputNodes := make([]*node, 0, len(working)+len(graceNodes))
	outputNodes = append(outputNodes, working...)
	if cfg.keepGraceInOutput {
		outputNodes = append(outputNodes, graceNodes...)
	}

	vlessCount, vmessCount, trojanCount := 0, 0, 0
	ipv4Count, ipv6Count, domainCount := 0, 0, 0
	for _, n := range outputNodes {
		switch n.proto {
		case "vless":
			vlessCount++
		case "vmess":
			vmessCount++
		case "trojan":
			trojanCount++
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
	fmt.Printf("Final breakdown -> vless=%d | vmess=%d | trojan=%d | allowInsecure=%v | addr(ipv4=%d, ipv6=%d, domain=%d)\n",
		vlessCount, vmessCount, trojanCount, cfg.allowInsecure, ipv4Count, ipv6Count, domainCount)

	if len(stateNodes) > 0 {
		var needLookup []*node
		for _, n := range stateNodes {
			if n.country == "" || n.country == "UN" {
				needLookup = append(needLookup, n)
			}
		}
		if len(needLookup) > 0 {
			t = time.Now()
			fmt.Printf("Resolving country codes for %d V2Ray config(s) (reusing %d cached)...\n",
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
	if len(outputNodes) == 0 {
		fmt.Printf("WARNING: 0 working V2Ray TLS configs saved to %s (check sample logs above)\n", cfg.outFile)
	}
	fmt.Printf("Saved %s, %s, and %s | total runtime: %s\n",
		cfg.outFile, cfg.outB64File, cfg.stateFile, time.Since(startTime).Round(time.Millisecond))
}

func sortNodes(nodes []*node) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].country != nodes[j].country {
			return nodes[i].country < nodes[j].country
		}
		if nodes[i].proto != nodes[j].proto {
			return nodes[i].proto < nodes[j].proto
		}
		if nodes[i].transport != nodes[j].transport {
			return nodes[i].transport < nodes[j].transport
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

func parseQueryNormalized(rawQuery string) url.Values {
	if strings.Contains(rawQuery, ";") {
		rawQuery = strings.ReplaceAll(rawQuery, ";", "&")
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return url.Values{}
	}
	return q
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

func parseALPN(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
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

func normalizeTransport(t string) (string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	switch t {
	case "", "tcp", "raw", "none":
		return "tcp", true
	case "ws", "websocket":
		return "ws", true
	case "grpc":
		return "grpc", true
	case "httpupgrade":
		return "httpupgrade", true
	case "http", "h2":
		return "http", true
	default:
		return t, false
	}
}

func needsHostHeader(transport string) bool {
	return transport == "ws" || transport == "httpupgrade" || transport == "http"
}

func splitWSEarlyData(rawPath string) (string, int) {
	cleanPath := strings.TrimSpace(rawPath)
	if cleanPath == "" {
		return "/", 0
	}
	if !strings.HasPrefix(cleanPath, "/") {
		cleanPath = "/" + cleanPath
	}
	qIdx := strings.Index(cleanPath, "?")
	if qIdx == -1 {
		return cleanPath, 0
	}
	q := parseQueryNormalized(cleanPath[qIdx+1:])
	edStr := queryGetFold(q, "ed")
	if edStr == "" {
		return cleanPath, 0
	}
	n, err := strconv.Atoi(edStr)
	if err != nil || n <= 0 {
		return cleanPath, 0
	}
	for k := range q {
		if strings.EqualFold(k, "ed") {
			q.Del(k)
		}
	}
	base := cleanPath[:qIdx]
	if enc := q.Encode(); enc != "" {
		return base + "?" + enc, n
	}
	return base, n
}

func buildUserinfo(id string) *url.Userinfo {
	if u, p, ok := strings.Cut(id, ":"); ok {
		return url.UserPassword(u, p)
	}
	return url.User(id)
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

func jsonString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return strings.TrimSpace(t.String())
	case float64:
		return strconv.FormatFloat(t, 'f', 0, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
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
			for _, u := range extractV2RayURIs(string(data)) {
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
			req.Header.Set("User-Agent", "v2ray-config-tester/3.0")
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
			uris := extractV2RayURIs(string(body))
			if len(uris) > 0 {
				fmt.Printf("  [ok]   %s -> %d URIs\n", rawURL, len(uris))
			} else {
				fmt.Printf("  [none] %s -> 0 URIs\n", rawURL)
			}
			mu.Lock()
			all = append(all, uris...)
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	return all
}

func extractV2RayURIs(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	if uris := scanV2RayLines(body); len(uris) > 0 {
		return uris
	}
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, body)
	if decoded, err := decodeBase64Flexible(compact); err == nil {
		return scanV2RayLines(string(decoded))
	}
	return nil
}

func scanV2RayLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "vless://") ||
			strings.HasPrefix(lower, "vmess://") ||
			strings.HasPrefix(lower, "trojan://") {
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

func parseAndDedup(seeds []prevSeed, newLines []string, cfg config) ([]*node, []*node, map[string]int) {
	preSeen := make(map[string]bool)
	drops := make(map[string]int)
	var rawPrev, rawNew []*node

	for _, s := range seeds {
		n, _ := parseURI(s.uri, cfg)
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
		n, reason := parseURI(line, cfg)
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
		collect := func(list []*node) {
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

			applyList := func(list []*node, isPrev bool) []*node {
				out := make([]*node, 0, len(list))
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

	seen := make(map[string]bool)
	var prevNodes, newNodes []*node

	for _, n := range rawPrev {
		if seen[n.dedupKey] {
			continue
		}
		seen[n.dedupKey] = true
		prevNodes = append(prevNodes, n)
	}
	for _, n := range rawNew {
		if seen[n.dedupKey] {
			drops["duplicate_ip"]++
			continue
		}
		seen[n.dedupKey] = true
		newNodes = append(newNodes, n)
	}

	return prevNodes, newNodes, drops
}

func parseURI(raw string, cfg config) (*node, string) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(strings.TrimSpace(raw), cfg)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(strings.TrimSpace(raw), cfg)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(strings.TrimSpace(raw), cfg)
	default:
		return nil, "bad_scheme"
	}
}

func parseVLESS(raw string, cfg config) (*node, string) {
	cleanRaw := raw
	if idx := strings.Index(cleanRaw, "#"); idx != -1 {
		cleanRaw = cleanRaw[:idx]
	}
	u, err := url.Parse(cleanRaw)
	if err != nil {
		return nil, "bad_fields"
	}
	uuid := ""
	if u.User != nil {
		uuid = strings.TrimSpace(u.User.Username())
	}
	host := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	if uuid == "" || !isValidHost(host) {
		return nil, "bad_fields"
	}
	if parsed := net.ParseIP(host); parsed != nil && !isPublicIP(parsed) {
		return nil, "bad_fields"
	}

	port := 443
	if pStr := strings.TrimSpace(u.Port()); pStr != "" {
		var ok bool
		port, ok = parsePort(pStr)
		if !ok {
			return nil, "bad_fields"
		}
	}
	if cfg.onlyPort > 0 && port != cfg.onlyPort {
		return nil, fmt.Sprintf("port_not_%d", cfg.onlyPort)
	}

	q := parseQueryNormalized(u.RawQuery)
	sec := strings.ToLower(queryGetFold(q, "security"))
	if sec == "reality" {
		return nil, "reality_skipped"
	}
	if sec != "tls" && sec != "xtls" {
		return nil, "not_tls"
	}

	transport, ok := normalizeTransport(queryGetFold(q, "type", "net"))
	if !ok {
		return nil, "bad_transport"
	}

	origSNI := queryGetFold(q, "sni", "peer")
	hostHeader := queryGetFold(q, "host")
	if needsHostHeader(transport) && hostHeader == "" {
		if origSNI != "" && net.ParseIP(origSNI) == nil {
			hostHeader = origSNI
		} else if net.ParseIP(host) == nil {
			hostHeader = host
		}
	}

	path := queryGetFold(q, "path")
	serviceName := queryGetFold(q, "serviceName", "service_name")
	grpcMode := queryGetFold(q, "mode")
	encryption := queryGetFold(q, "encryption")
	if encryption == "" {
		encryption = "none"
	}
	flow := ""
	if transport == "tcp" {
		flow = queryGetFold(q, "flow")
	}
	alpnRaw := queryGetFold(q, "alpn")
	alpn := parseALPN(alpnRaw)
	fp := queryGetFold(q, "fp")
	testSNI := resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI)

	outQ := url.Values{}
	outQ.Set("encryption", encryption)
	outQ.Set("security", "tls")
	outQ.Set("sni", cfg.targetSNI)
	if cfg.allowInsecure {
		outQ.Set("allowInsecure", "1")
		outQ.Set("insecure", "1")
	} else {
		outQ.Set("allowInsecure", "0")
		outQ.Set("insecure", "0")
	}
	outQ.Set("type", transport)
	if hostHeader != "" {
		outQ.Set("host", hostHeader)
	}
	if path != "" {
		outQ.Set("path", path)
	}
	if serviceName != "" {
		outQ.Set("serviceName", serviceName)
	}
	if grpcMode != "" {
		outQ.Set("mode", grpcMode)
	}
	if flow != "" {
		outQ.Set("flow", flow)
	}
	if alpnRaw != "" {
		outQ.Set("alpn", alpnRaw)
	}
	if fp != "" {
		outQ.Set("fp", fp)
	}

	outURL := url.URL{
		Scheme:   "vless",
		User:     url.User(uuid),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: outQ.Encode(),
	}

	n := &node{
		proto:       "vless",
		host:        host,
		port:        port,
		id:          uuid,
		encryption:  encryption,
		transport:   transport,
		hostHeader:  hostHeader,
		path:        path,
		serviceName: serviceName,
		grpcMode:    grpcMode,
		flow:        flow,
		alpn:        alpn,
		fp:          fp,
		testSNI:     testSNI,
	}
	n.applyServer = func(newHost string) {
		n.host = newHost
		outURL.Host = net.JoinHostPort(newHost, strconv.Itoa(port))
		n.dedupKey = fmt.Sprintf("vless|%s|%d|%s|%s|%s|%s|%s",
			strings.ToLower(newHost), port, uuid, transport, strings.ToLower(hostHeader), path, serviceName)
	}
	n.rewriteURI = func(label string) string {
		c := outURL
		c.Fragment = label
		return c.String()
	}
	n.applyServer(host)
	return n, ""
}

func parseTrojan(raw string, cfg config) (*node, string) {
	cleanRaw := raw
	if idx := strings.Index(cleanRaw, "#"); idx != -1 {
		cleanRaw = cleanRaw[:idx]
	}
	u, err := url.Parse(cleanRaw)
	if err != nil {
		return nil, "bad_fields"
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
		if p, hasColon := u.User.Password(); hasColon {
			pass = pass + ":" + p
		}
	}
	host := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	if pass == "" || !isValidHost(host) {
		return nil, "bad_fields"
	}
	if parsed := net.ParseIP(host); parsed != nil && !isPublicIP(parsed) {
		return nil, "bad_fields"
	}

	port := 443
	if pStr := strings.TrimSpace(u.Port()); pStr != "" {
		var ok bool
		port, ok = parsePort(pStr)
		if !ok {
			return nil, "bad_fields"
		}
	}
	if cfg.onlyPort > 0 && port != cfg.onlyPort {
		return nil, fmt.Sprintf("port_not_%d", cfg.onlyPort)
	}

	q := parseQueryNormalized(u.RawQuery)
	sec := strings.ToLower(queryGetFold(q, "security"))
	if sec == "reality" {
		return nil, "reality_skipped"
	}
	if sec == "none" {
		return nil, "not_tls"
	}

	transport, ok := normalizeTransport(queryGetFold(q, "type", "net"))
	if !ok {
		return nil, "bad_transport"
	}

	origSNI := queryGetFold(q, "sni", "peer")
	hostHeader := queryGetFold(q, "host")
	if needsHostHeader(transport) && hostHeader == "" {
		if origSNI != "" && net.ParseIP(origSNI) == nil {
			hostHeader = origSNI
		} else if net.ParseIP(host) == nil {
			hostHeader = host
		}
	}

	path := queryGetFold(q, "path")
	serviceName := queryGetFold(q, "serviceName", "service_name")
	grpcMode := queryGetFold(q, "mode")
	alpnRaw := queryGetFold(q, "alpn")
	alpn := parseALPN(alpnRaw)
	fp := queryGetFold(q, "fp")
	testSNI := resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI)

	outQ := url.Values{}
	outQ.Set("security", "tls")
	outQ.Set("sni", cfg.targetSNI)
	if cfg.allowInsecure {
		outQ.Set("allowInsecure", "1")
		outQ.Set("insecure", "1")
	} else {
		outQ.Set("allowInsecure", "0")
		outQ.Set("insecure", "0")
	}
	outQ.Set("type", transport)
	if hostHeader != "" {
		outQ.Set("host", hostHeader)
	}
	if path != "" {
		outQ.Set("path", path)
	}
	if serviceName != "" {
		outQ.Set("serviceName", serviceName)
	}
	if grpcMode != "" {
		outQ.Set("mode", grpcMode)
	}
	if alpnRaw != "" {
		outQ.Set("alpn", alpnRaw)
	}
	if fp != "" {
		outQ.Set("fp", fp)
	}

	outURL := url.URL{
		Scheme:   "trojan",
		User:     buildUserinfo(pass),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: outQ.Encode(),
	}

	n := &node{
		proto:       "trojan",
		host:        host,
		port:        port,
		id:          pass,
		transport:   transport,
		hostHeader:  hostHeader,
		path:        path,
		serviceName: serviceName,
		grpcMode:    grpcMode,
		alpn:        alpn,
		fp:          fp,
		testSNI:     testSNI,
	}
	n.applyServer = func(newHost string) {
		n.host = newHost
		outURL.Host = net.JoinHostPort(newHost, strconv.Itoa(port))
		n.dedupKey = fmt.Sprintf("trojan|%s|%d|%s|%s|%s|%s|%s",
			strings.ToLower(newHost), port, pass, transport, strings.ToLower(hostHeader), path, serviceName)
	}
	n.rewriteURI = func(label string) string {
		c := outURL
		c.Fragment = label
		return c.String()
	}
	n.applyServer(host)
	return n, ""
}

func parseVMess(raw string, cfg config) (*node, string) {
	payload := raw[len("vmess://"):]
	if idx := strings.Index(payload, "#"); idx != -1 {
		payload = payload[:idx]
	}
	payload = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, payload)
	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		return nil, "bad_fields"
	}

	dec := json.NewDecoder(bytes.NewReader(decoded))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, "bad_fields"
	}

	host := strings.Trim(jsonString(m, "add"), "[]")
	uuid := jsonString(m, "id")
	if uuid == "" || !isValidHost(host) {
		return nil, "bad_fields"
	}
	if parsed := net.ParseIP(host); parsed != nil && !isPublicIP(parsed) {
		return nil, "bad_fields"
	}

	port, ok := parsePort(jsonString(m, "port"))
	if !ok {
		return nil, "bad_fields"
	}
	if cfg.onlyPort > 0 && port != cfg.onlyPort {
		return nil, fmt.Sprintf("port_not_%d", cfg.onlyPort)
	}

	if !strings.EqualFold(jsonString(m, "tls"), "tls") {
		return nil, "not_tls"
	}

	transport, ok := normalizeTransport(jsonString(m, "net"))
	if !ok {
		return nil, "bad_transport"
	}

	aid := 0
	if aidStr := jsonString(m, "aid"); aidStr != "" {
		if v, err := strconv.Atoi(aidStr); err == nil && v >= 0 {
			aid = v
		}
	}
	scy := strings.ToLower(jsonString(m, "scy"))
	switch scy {
	case "", "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305":
		if scy == "" {
			scy = "auto"
		}
	default:
		scy = "auto"
	}

	origSNI := jsonString(m, "sni")
	hostHeader := jsonString(m, "host")
	if needsHostHeader(transport) && hostHeader == "" {
		if origSNI != "" && net.ParseIP(origSNI) == nil {
			hostHeader = origSNI
		} else if net.ParseIP(host) == nil {
			hostHeader = host
		}
	}

	headerType := jsonString(m, "type")
	if headerType == "" {
		headerType = "none"
	}
	path := jsonString(m, "path")
	serviceName := ""
	if transport == "grpc" {
		serviceName = path
	}
	alpnRaw := jsonString(m, "alpn")
	alpn := parseALPN(alpnRaw)
	fp := jsonString(m, "fp")
	testSNI := resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI)

	insecureStr := "0"
	if cfg.allowInsecure {
		insecureStr = "1"
	}

	n := &node{
		proto:       "vmess",
		host:        host,
		port:        port,
		id:          uuid,
		alterID:     aid,
		security:    scy,
		transport:   transport,
		headerType:  headerType,
		hostHeader:  hostHeader,
		path:        path,
		serviceName: serviceName,
		alpn:        alpn,
		fp:          fp,
		testSNI:     testSNI,
	}
	n.applyServer = func(newHost string) {
		n.host = newHost
		n.dedupKey = fmt.Sprintf("vmess|%s|%d|%s|%s|%s|%s|%s",
			strings.ToLower(newHost), port, uuid, transport, strings.ToLower(hostHeader), path, serviceName)
	}
	n.rewriteURI = func(label string) string {
		out := map[string]string{
			"v":             "2",
			"ps":            label,
			"add":           n.host,
			"port":          strconv.Itoa(n.port),
			"id":            n.id,
			"aid":           strconv.Itoa(n.alterID),
			"scy":           n.security,
			"net":           n.transport,
			"type":          n.headerType,
			"host":          n.hostHeader,
			"path":          n.path,
			"tls":           "tls",
			"sni":           cfg.targetSNI,
			"allowInsecure": insecureStr,
			"insecure":      insecureStr,
		}
		if alpnRaw != "" {
			out["alpn"] = alpnRaw
		}
		if fp != "" {
			out["fp"] = fp
		}
		b, _ := json.Marshal(out)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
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

func testAllNodes(nodes []*node, cfg config, concurrency int, tcpTimeout, timeout time.Duration, baseStats, ytStats *failStats) []*node {
	if len(nodes) == 0 {
		return nil
	}

	portSlots := make(chan int, concurrency)
	for i := 0; i < concurrency; i++ {
		portSlots <- baseListenPort + i
	}

	jobs := make(chan *node)
	go func() {
		defer close(jobs)
		for _, n := range nodes {
			jobs <- n
		}
	}()

	var working []*node
	var mu sync.Mutex
	var tested atomic.Int64
	var okCount atomic.Int64
	var wg sync.WaitGroup
	total := int64(len(nodes))

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				localPort := <-portSlots
				ok := testSingleNode(n, localPort, cfg, tcpTimeout, timeout, baseStats, ytStats)
				portSlots <- localPort

				if ok {
					okCount.Add(1)
					mu.Lock()
					working = append(working, n)
					mu.Unlock()
				}
				done := tested.Add(1)
				if done%100 == 0 || done == total {
					fmt.Printf("Progress: %d/%d tested | passed so far: %d\n", done, total, okCount.Load())
				}
			}
		}()
	}
	wg.Wait()
	return working
}

func buildSingBoxConfig(n *node, localPort int, cfg config) ([]byte, error) {
	tlsCfg := map[string]any{
		"enabled":  true,
		"insecure": cfg.allowInsecure,
	}
	if n.testSNI != "" {
		tlsCfg["server_name"] = n.testSNI
	}
	if len(n.alpn) > 0 {
		tlsCfg["alpn"] = n.alpn
	}

	outbound := map[string]any{
		"type":        n.proto,
		"tag":         "proxy",
		"server":      n.host,
		"server_port": n.port,
		"tls":         tlsCfg,
	}

	switch n.proto {
	case "vless":
		outbound["uuid"] = n.id
		if n.flow != "" && n.transport == "tcp" {
			outbound["flow"] = n.flow
		}
	case "vmess":
		outbound["uuid"] = n.id
		outbound["security"] = n.security
		outbound["alter_id"] = n.alterID
	case "trojan":
		outbound["password"] = n.id
	default:
		return nil, fmt.Errorf("unsupported proto: %s", n.proto)
	}

	switch n.transport {
	case "ws":
		cleanPath, maxED := splitWSEarlyData(n.path)
		ws := map[string]any{
			"type": "ws",
			"path": cleanPath,
		}
		if maxED > 0 {
			ws["max_early_data"] = maxED
			ws["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if n.hostHeader != "" {
			ws["headers"] = map[string]string{"Host": n.hostHeader}
		}
		outbound["transport"] = ws
	case "grpc":
		grpc := map[string]any{
			"type": "grpc",
		}
		if n.serviceName != "" {
			grpc["service_name"] = n.serviceName
		}
		outbound["transport"] = grpc
	case "httpupgrade":
		hu := map[string]any{
			"type": "httpupgrade",
		}
		if n.path != "" {
			hu["path"] = n.path
		}
		if n.hostHeader != "" {
			hu["host"] = n.hostHeader
		}
		outbound["transport"] = hu
	case "http":
		ht := map[string]any{
			"type": "http",
		}
		if n.path != "" {
			ht["path"] = n.path
		}
		if n.hostHeader != "" {
			ht["host"] = []string{n.hostHeader}
		}
		outbound["transport"] = ht
	}

	sbCfg := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": false,
		},
		"inbounds": []map[string]any{
			{
				"type":        "http",
				"tag":         "http-in",
				"listen":      "127.0.0.1",
				"listen_port": localPort,
			},
		},
		"outbounds": []map[string]any{outbound},
	}
	return json.Marshal(sbCfg)
}

func writeTempConfig(rawJSON []byte) (string, error) {
	tmp, err := os.CreateTemp("", "sb-*.json")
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

func testSingleNode(n *node, localPort int, cfg config, tcpTimeout, timeout time.Duration, baseStats, ytStats *failStats) bool {
	dialAddr := net.JoinHostPort(n.host, strconv.Itoa(n.port))
	tcpConn, err := net.DialTimeout("tcp", dialAddr, tcpTimeout)
	if err != nil {
		baseStats.tcpErr.Add(1)
		baseStats.addSample("tcp", err.Error())
		return false
	}
	tcpConn.Close()

	rawJSON, err := buildSingBoxConfig(n, localPort, cfg)
	if err != nil {
		baseStats.startErr.Add(1)
		baseStats.addSample("config", err.Error())
		return false
	}
	tmpPath, err := writeTempConfig(rawJSON)
	if err != nil {
		baseStats.startErr.Add(1)
		baseStats.addSample("tmpfile", err.Error())
		return false
	}
	defer os.Remove(tmpPath)

	cmd := exec.Command(cfg.singBoxBin, "run", "-c", tmpPath)
	var procLog bytes.Buffer
	cmd.Stdout = &procLog
	cmd.Stderr = &procLog
	if err := cmd.Start(); err != nil {
		baseStats.startErr.Add(1)
		baseStats.addSample("start", err.Error())
		return false
	}

	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()

	var stopOnce sync.Once
	stopProc := func() {
		stopOnce.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-exited
		})
	}
	defer stopProc()

	listenAddr := fmt.Sprintf("127.0.0.1:%d", localPort)
	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			fallback := "sing-box exited early"
			if waitErr != nil {
				fallback = waitErr.Error()
			}
			baseStats.startErr.Add(1)
			baseStats.addSample("exit", lastLine(procLog.String(), fallback))
			return false
		default:
		}
		conn, err := net.DialTimeout("tcp", listenAddr, 40*time.Millisecond)
		if err == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		stopProc()
		baseStats.startErr.Add(1)
		baseStats.addSample("listen", lastLine(procLog.String(), "timed out waiting for local HTTP proxy port"))
		return false
	}

	proxyURL, err := url.Parse("http://" + listenAddr)
	if err != nil {
		stopProc()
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
		stopProc()
		baseStats.otherErr.Add(1)
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		stopProc()
		baseStats.record("base204", err, 0, procLog.String())
		return false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		stopProc()
		baseStats.record("base204", nil, resp.StatusCode, procLog.String())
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
		stopProc()
		ytStats.otherErr.Add(1)
		return false
	}
	ytReq.Header.Set("User-Agent", ytUserAgent)
	ytResp, err := client.Do(ytReq)
	if err != nil {
		stopProc()
		ytStats.record("youtube", err, 0, procLog.String())
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(ytResp.Body, 4096))
	ytResp.Body.Close()

	ytOK := ytResp.StatusCode == http.StatusNoContent
	if !strings.Contains(strings.ToLower(cfg.ytTestURL), "generate_204") {
		ytOK = ytResp.StatusCode >= 200 && ytResp.StatusCode < 300
	}
	if !ytOK {
		stopProc()
		ytStats.record("youtube", nil, ytResp.StatusCode, procLog.String())
		return false
	}
	return true
}

func resolveCountries(nodes []*node, ipinfoToken string) {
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

	byIP := make(map[string][]*node)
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
	stats := &countryLookupStats{}
	results := make(map[string]string, len(ips))
	var pendingBatch []string
	var ipinfoAuthFailed atomic.Bool

	if ipinfoToken != "" {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for _, ip := range ips {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				if !ipinfoAuthFailed.Load() {
					if cc := lookupIPInfoLite(client, addr, ipinfoToken, stats, &ipinfoAuthFailed); cc != "" {
						stats.ipinfoLiteOK.Add(1)
						mu.Lock()
						results[addr] = cc
						mu.Unlock()
						return
					}
					if !ipinfoAuthFailed.Load() {
						if cc := lookupIPInfoStd(client, addr, ipinfoToken, stats, &ipinfoAuthFailed); cc != "" {
							stats.ipinfoStdOK.Add(1)
							mu.Lock()
							results[addr] = cc
							mu.Unlock()
							return
						}
					}
				}
				mu.Lock()
				pendingBatch = append(pendingBatch, addr)
				mu.Unlock()
			}(ip)
		}
		wg.Wait()
	} else {
		fmt.Println("  [country] IPINFO_TOKEN is empty — using ip-api.com batch fallback")
		pendingBatch = ips
	}

	for i := 0; i < len(pendingBatch); i += 100 {
		if i > 0 {
			time.Sleep(1500 * time.Millisecond)
		}
		end := i + 100
		if end > len(pendingBatch) {
			end = len(pendingBatch)
		}
		for ip, cc := range lookupIPAPIBatch(client, pendingBatch[i:end], stats) {
			results[ip] = cc
			stats.ipapiOK.Add(1)
		}
	}

	unresolved := 0
	for ip, group := range byIP {
		cc := results[ip]
		if cc == "" {
			cc = "UN"
			unresolved += len(group)
		}
		for _, n := range group {
			n.country = cc
		}
	}

	fmt.Printf("  [country] unique_ips=%d | resolved=%d | ipinfo_lite=%d | ipinfo_std=%d | ipapi=%d | nodes_UN=%d\n",
		len(ips), len(results), stats.ipinfoLiteOK.Load(), stats.ipinfoStdOK.Load(), stats.ipapiOK.Load(), unresolved)
	for _, sample := range stats.snapshotSamples() {
		fmt.Printf("  [country-err] %s\n", sample)
	}
}

func resolveIP(host string) string {
	if parsed := net.ParseIP(host); parsed != nil {
		return parsed.String()
	}
	return lookupBestIP(host, net.DefaultResolver)
}

func lookupIPInfoLite(client *http.Client, ip, ipinfoToken string, stats *countryLookupStats, authFailed *atomic.Bool) string {
	endpoint := fmt.Sprintf("https://api.ipinfo.io/lite/%s?token=%s", url.PathEscape(ip), url.QueryEscape(ipinfoToken))
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "v2ray-config-tester/3.0")
	resp, err := client.Do(req)
	if err != nil {
		stats.addSample("ipinfo_lite", err.Error())
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		authFailed.Store(true)
	}
	if resp.StatusCode != http.StatusOK {
		stats.addSample("ipinfo_lite", fmt.Sprintf("HTTP %d: %s", resp.StatusCode, readSnippet(resp.Body)))
		return ""
	}
	var res struct {
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		stats.addSample("ipinfo_lite", "json: "+err.Error())
		return ""
	}
	if len(res.CountryCode) == 2 {
		return strings.ToUpper(res.CountryCode)
	}
	if len(res.Country) == 2 {
		return strings.ToUpper(res.Country)
	}
	stats.addSample("ipinfo_lite", "missing 2-letter country field")
	return ""
}

func lookupIPInfoStd(client *http.Client, ip, ipinfoToken string, stats *countryLookupStats, authFailed *atomic.Bool) string {
	endpoint := fmt.Sprintf("https://ipinfo.io/%s/json?token=%s", url.PathEscape(ip), url.QueryEscape(ipinfoToken))
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "v2ray-config-tester/3.0")
	resp, err := client.Do(req)
	if err != nil {
		stats.addSample("ipinfo_std", err.Error())
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		authFailed.Store(true)
	}
	if resp.StatusCode != http.StatusOK {
		stats.addSample("ipinfo_std", fmt.Sprintf("HTTP %d: %s", resp.StatusCode, readSnippet(resp.Body)))
		return ""
	}
	var res struct {
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		stats.addSample("ipinfo_std", "json: "+err.Error())
		return ""
	}
	if len(res.Country) == 2 {
		return strings.ToUpper(res.Country)
	}
	if len(res.CountryCode) == 2 {
		return strings.ToUpper(res.CountryCode)
	}
	stats.addSample("ipinfo_std", "missing 2-letter country field")
	return ""
}

func lookupIPAPIBatch(client *http.Client, ips []string, stats *countryLookupStats) map[string]string {
	out := make(map[string]string, len(ips))
	payload, err := json.Marshal(ips)
	if err != nil {
		return out
	}
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(3 * time.Second)
		}
		req, err := http.NewRequest(
			http.MethodPost,
			"http://ip-api.com/batch?fields=status,query,countryCode,message",
			bytes.NewReader(payload),
		)
		if err != nil {
			return out
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "v2ray-config-tester/3.0")
		resp, err := client.Do(req)
		if err != nil {
			stats.addSample("ipapi", err.Error())
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			stats.addSample("ipapi", fmt.Sprintf("HTTP %d: %s", resp.StatusCode, readSnippet(bytes.NewReader(body))))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			stats.addSample("ipapi", fmt.Sprintf("HTTP %d: %s", resp.StatusCode, readSnippet(bytes.NewReader(body))))
			return out
		}
		var rows []struct {
			Status      string `json:"status"`
			Query       string `json:"query"`
			CountryCode string `json:"countryCode"`
			Message     string `json:"message"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			stats.addSample("ipapi", "json: "+err.Error())
			return out
		}
		for _, r := range rows {
			if r.Status == "success" && len(r.CountryCode) == 2 {
				out[r.Query] = strings.ToUpper(r.CountryCode)
			} else if r.Message != "" {
				stats.addSample("ipapi", fmt.Sprintf("%s: %s", r.Query, r.Message))
			}
		}
		return out
	}
	return out
}

func writeOutputsAndState(outputNodes, stateNodes []*node, cfg config, checkTime string) error {
	if dir := filepath.Dir(cfg.outFile); dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	if dir := filepath.Dir(cfg.outB64File); dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}

	lines := make([]string, 0, len(outputNodes))
	counts := make(map[string]int)
	labelsByKey := make(map[string]string, len(outputNodes))

	for _, n := range outputNodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		groupKey := cc + "|" + n.proto + "|" + n.transport
		counts[groupKey]++
		label := fmt.Sprintf("%s %s %s %02d", cc, strings.ToUpper(n.proto), strings.ToUpper(n.transport), counts[groupKey])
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
	if dir := filepath.Dir(cfg.stateFile); dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	entries := make([]stateEntry, 0, len(stateNodes))
	for _, n := range stateNodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		label := labelsByKey[n.dedupKey]
		if label == "" {
			label = fmt.Sprintf("%s %s %s", cc, strings.ToUpper(n.proto), strings.ToUpper(n.transport))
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
