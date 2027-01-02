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
	defaultTargetSNI     = "youtube.com"
	defaultTestURL       = "http://cp.cloudflare.com/generate_204"
	defaultYTTestURL     = "https://www.youtube.com/generate_204"
	defaultOutFile       = "v2ray-working.txt"
	defaultOutB64        = "v2ray-working-base64.txt"
	defaultStateFile     = "working-state.json"
	defaultMaxTest       = 1200
	defaultTargetWorking = 450
	defaultMaxSaved      = 300
	defaultMaxPerCountry = 30
	defaultConc          = 60
	defaultRetryConc     = 20
	fetchTimeout         = 15 * time.Second
	dnsTimeout           = 3 * time.Second
	dnsConcurrency       = 64
	defaultTCPSec        = 1
	defaultProxySec      = 4
	defaultRetrySec      = 6
	defaultYTSec         = 4
	maxFeedBytes         = 20 << 20
	baseListenPort       = 20000
	maxSampleLogs        = 5
	ytUserAgent          = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

type prevSeed struct {
	uri, lastOK, country string
	misses               int
}

type stateEntry struct {
	URI       string `json:"uri"`
	Country   string `json:"country,omitempty"`
	Misses    int    `json:"misses"`
	LastOK    string `json:"last_ok,omitempty"`
	LastCheck string `json:"last_check,omitempty"`
}

type node struct {
	proto, host, id, encryption, security, transport string
	headerType, hostHeader, path, serviceName        string
	grpcMode, flow, fp, testSNI, lastOK              string
	country, dedupKey, exitCC                        string
	port, alterID, prevMisses, misses                int
	latencyMs                                        int64
	alpn                                             []string
	fromPrev                                         bool
	applyServer                                      func(string)
	rewriteURI                                       func(string) string
}

type failStats struct {
	passedBase, tcpErr, startErr, proxy502, tlsErr atomic.Int64
	timeoutErr, eofResetErr, badStatusErr, otherErr atomic.Int64
	mu                                             sync.Mutex
	samples                                        []string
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.samples) >= maxSampleLogs {
		return
	}
	for _, e := range s.samples {
		if e == entry {
			return
		}
	}
	s.samples = append(s.samples, entry)
}

func (s *failStats) record(stage string, err error, statusCode int, procLogs string) {
	c := strings.ToLower(procLogs)
	if err != nil {
		c += " " + strings.ToLower(err.Error())
	}
	switch {
	case strings.Contains(c, "x509") || strings.Contains(c, "certificate") || strings.Contains(c, "tls") || strings.Contains(c, "handshake") || strings.Contains(c, "record overflow"):
		s.tlsErr.Add(1)
	case strings.Contains(c, "timeout") || strings.Contains(c, "deadline exceeded"):
		s.timeoutErr.Add(1)
	case strings.Contains(c, "eof") || strings.Contains(c, "reset") || strings.Contains(c, "refused") || strings.Contains(c, "broken pipe") || strings.Contains(c, "unreachable") || strings.Contains(c, "closed"):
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

func (s *failStats) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.samples))
	copy(out, s.samples)
	return out
}

type countryStats struct {
	ipinfoLiteOK, ipinfoStdOK, ipapiOK atomic.Int64
	mu                                 sync.Mutex
	samples                            []string
}

func (s *countryStats) addSample(source, msg string) {
	msg = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " "))
	if len(msg) > 160 {
		msg = msg[:160] + "..."
	}
	entry := fmt.Sprintf("[%s] %s", source, msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.samples) >= maxSampleLogs {
		return
	}
	for _, e := range s.samples {
		if e == entry {
			return
		}
	}
	s.samples = append(s.samples, entry)
}

func (s *countryStats) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.samples))
	copy(out, s.samples)
	return out
}

type config struct {
	singBoxBin, sourcesFile, outFile, outB64File, stateFile string
	targetSNI, testURL, ytTestURL, ipinfoToken              string
	testTargetSNI, resolveToIP, allowInsecure               bool
	keepGraceInOutput, checkYouTube                         bool
	onlyPort, maxMisses, maxTest, targetWorking             int
	maxSaved, maxPerCountry, concurrency, retryConcurrency  int
	tcpTimeout, proxyTimeout, retryTimeout, ytTimeout       time.Duration
}

func main() {
	startTime := time.Now()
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
		onlyPort:          clamp(envInt("ONLY_PORT", 0), 0, 65535, 0),
		maxMisses:         clamp(envInt("MAX_MISSES", 3), 1, 50, 3),
		keepGraceInOutput: envBool("KEEP_GRACE_IN_OUTPUT", true),
		testURL:           envStr("TEST_URL", defaultTestURL),
		checkYouTube:      envBool("CHECK_YOUTUBE", true),
		ytTestURL:         envStr("YT_TEST_URL", defaultYTTestURL),
		maxTest:           maxZero(envInt("MAX_TEST", defaultMaxTest)),
		targetWorking:     maxZero(envInt("TARGET_WORKING", defaultTargetWorking)),
		maxSaved:          maxZero(envInt("MAX_SAVED", defaultMaxSaved)),
		maxPerCountry:     maxZero(envInt("MAX_PER_COUNTRY", defaultMaxPerCountry)),
		concurrency:       clamp(envInt("CONCURRENCY", defaultConc), 1, 120, defaultConc),
		retryConcurrency:  clamp(envInt("RETRY_CONCURRENCY", defaultRetryConc), 1, 60, defaultRetryConc),
		tcpTimeout:        time.Duration(posOr(envInt("TCP_TIMEOUT_SEC", defaultTCPSec), defaultTCPSec)) * time.Second,
		proxyTimeout:      time.Duration(posOr(envInt("PROXY_TIMEOUT_SEC", defaultProxySec), defaultProxySec)) * time.Second,
		retryTimeout:      time.Duration(posOr(envInt("RETRY_TIMEOUT_SEC", defaultRetrySec), defaultRetrySec)) * time.Second,
		ytTimeout:         time.Duration(posOr(envInt("YT_TIMEOUT_SEC", defaultYTSec), defaultYTSec)) * time.Second,
		ipinfoToken:       strings.TrimSpace(os.Getenv("IPINFO_TOKEN")),
	}

	if _, err := exec.LookPath(cfg.singBoxBin); err != nil {
		fmt.Fprintf(os.Stderr, "sing-box binary %q not found: %v\n", cfg.singBoxBin, err)
		os.Exit(1)
	}
	sources, err := loadSources(cfg.sourcesFile)
	if err != nil || len(sources) == 0 {
		fmt.Fprintf(os.Stderr, "failed to load sources from %s: %v\n", cfg.sourcesFile, err)
		os.Exit(1)
	}
	fmt.Printf("Core=%s | feeds=%d | conc=%d | onlyPort=%d | maxTest=%d | targetWorking=%d | maxSaved=%d | maxPerCC=%d | allowInsecure=%v | outSNI=%s | checkYT=%v\n",
		cfg.singBoxBin, len(sources), cfg.concurrency, cfg.onlyPort, cfg.maxTest, cfg.targetWorking, cfg.maxSaved, cfg.maxPerCountry, cfg.allowInsecure, cfg.targetSNI, cfg.checkYouTube)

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

	var working []*node
	passedMap := make(map[string]bool)
	prevPassed, prevRescued, newPassed := 0, 0, 0

	if len(prevNodes) > 0 {
		t = time.Now()
		oldStats, oldYT := &failStats{}, &failStats{}
		oldWorking := testAllNodes(prevNodes, cfg, cfg.concurrency, cfg.tcpTimeout, cfg.proxyTimeout, 0, oldStats, oldYT)
		var failedPrev []*node
		for _, n := range oldWorking {
			passedMap[n.dedupKey] = true
			working = append(working, n)
			prevPassed++
		}
		for _, n := range prevNodes {
			if !passedMap[n.dedupKey] {
				failedPrev = append(failedPrev, n)
			}
		}
		fmt.Printf("Old pass: %d/%d (base204=%d) in %s | fail(tcp=%d, st=%d, 502=%d, to=%d, eof=%d, tls=%d, http=%d, oth=%d)\n",
			prevPassed, len(prevNodes), oldStats.passedBase.Load(), time.Since(t).Round(time.Millisecond),
			oldStats.tcpErr.Load(), oldStats.startErr.Load(), oldStats.proxy502.Load(), oldStats.timeoutErr.Load(),
			oldStats.eofResetErr.Load(), oldStats.tlsErr.Load(), oldStats.badStatusErr.Load(), oldStats.otherErr.Load())

		if len(failedPrev) > 0 {
			t = time.Now()
			rStats, rYT := &failStats{}, &failStats{}
			rescued := testAllNodes(failedPrev, cfg, cfg.retryConcurrency, cfg.tcpTimeout*2, cfg.retryTimeout, 0, rStats, rYT)
			for _, n := range rescued {
				if !passedMap[n.dedupKey] {
					passedMap[n.dedupKey] = true
					working = append(working, n)
					prevRescued++
				}
			}
			fmt.Printf("Retry old: rescued=%d/%d in %s\n", prevRescued, len(failedPrev), time.Since(t).Round(time.Millisecond))
		}
	}

	newCandidates := newNodes
	rand.Shuffle(len(newCandidates), func(i, j int) {
		newCandidates[i], newCandidates[j] = newCandidates[j], newCandidates[i]
	})
	if cfg.maxTest > 0 && len(newCandidates) > cfg.maxTest {
		newCandidates = newCandidates[:cfg.maxTest]
	}

	needNew, skipNew := 0, false
	if cfg.targetWorking > 0 {
		if len(working) >= cfg.targetWorking {
			skipNew = true
		} else {
			needNew = cfg.targetWorking - len(working)
		}
	}

	if !skipNew && len(newCandidates) > 0 {
		t = time.Now()
		nStats, nYT := &failStats{}, &failStats{}
		fmt.Printf("Testing up to %d shuffled new config(s) (early-stop target=%d)...\n", len(newCandidates), needNew)
		foundNew := testAllNodes(newCandidates, cfg, cfg.concurrency, cfg.tcpTimeout, cfg.proxyTimeout, needNew, nStats, nYT)
		for _, n := range foundNew {
			if !passedMap[n.dedupKey] {
				passedMap[n.dedupKey] = true
				working = append(working, n)
				newPassed++
			}
		}
		fmt.Printf("New pass: +%d from %d sampled (base204=%d) in %s\n",
			newPassed, len(newCandidates), nStats.passedBase.Load(), time.Since(t).Round(time.Millisecond))
		fmt.Printf("New base204 fail -> tcp=%d | start=%d | proxy_502=%d | timeout=%d | eof/reset=%d | tls=%d | bad_status=%d | other=%d\n",
			nStats.tcpErr.Load(), nStats.startErr.Load(), nStats.proxy502.Load(), nStats.timeoutErr.Load(),
			nStats.eofResetErr.Load(), nStats.tlsErr.Load(), nStats.badStatusErr.Load(), nStats.otherErr.Load())
		if cfg.checkYouTube {
			fmt.Printf("New youtube fail -> tcp=%d | start=%d | proxy_502=%d | timeout=%d | eof/reset=%d | tls=%d | bad_status=%d | other=%d\n",
				nYT.tcpErr.Load(), nYT.startErr.Load(), nYT.proxy502.Load(), nYT.timeoutErr.Load(),
				nYT.eofResetErr.Load(), nYT.tlsErr.Load(), nYT.badStatusErr.Load(), nYT.otherErr.Load())
		}
		for _, s := range nStats.snapshot() {
			fmt.Printf("  [sample] %s\n", s)
		}
		for _, s := range nYT.snapshot() {
			fmt.Printf("  [sample] %s\n", s)
		}
	} else if skipNew {
		fmt.Printf("Skipping new pass: old working (%d) already meets TARGET_WORKING=%d\n", len(working), cfg.targetWorking)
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

	outputNodes, stateNodes, droppedCap := applyCapsAndResolveCountries(working, graceNodes, cfg)
	sortNodes(outputNodes)
	sortNodes(stateNodes)

	vlessC, vmessC, trojanC, v4C, v6C, domC := 0, 0, 0, 0, 0, 0
	for _, n := range outputNodes {
		switch n.proto {
		case "vless":
			vlessC++
		case "vmess":
			vmessC++
		case "trojan":
			trojanC++
		}
		if ip := net.ParseIP(n.host); ip != nil {
			if ip.To4() != nil {
				v4C++
			} else {
				v6C++
			}
		} else {
			domC++
		}
	}
	fmt.Printf("Retention -> old_ok=%d | grace=%d | removed=%d | new=%d | cap_trim=%d | saved=%d | state=%d\n",
		prevPassed+prevRescued, len(graceNodes), permRemoved, newPassed, droppedCap, len(outputNodes), len(stateNodes))
	fmt.Printf("Breakdown -> vless=%d | vmess=%d | trojan=%d | allowInsecure=%v | addr(v4=%d, v6=%d, dom=%d)\n",
		vlessC, vmessC, trojanC, cfg.allowInsecure, v4C, v6C, domC)

	if err := writeOutputsAndState(outputNodes, stateNodes, cfg, nowISO); err != nil {
		fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
		os.Exit(1)
	}
	if len(outputNodes) == 0 {
		fmt.Printf("WARNING: 0 working V2Ray TLS configs saved to %s\n", cfg.outFile)
	}
	fmt.Printf("Saved %s, %s, and %s | total runtime: %s\n",
		cfg.outFile, cfg.outB64File, cfg.stateFile, time.Since(startTime).Round(time.Millisecond))
}

func normLatency(ms int64) int64 {
	if ms <= 0 {
		return 999999
	}
	return ms
}

func applyCapsAndResolveCountries(working, grace []*node, cfg config) ([]*node, []*node, int) {
	sort.Slice(working, func(i, j int) bool {
		li, lj := normLatency(working[i].latencyMs), normLatency(working[j].latencyMs)
		if li != lj {
			return li < lj
		}
		return working[i].dedupKey < working[j].dedupKey
	})
	sort.Slice(grace, func(i, j int) bool {
		if grace[i].misses != grace[j].misses {
			return grace[i].misses < grace[j].misses
		}
		return grace[i].dedupKey < grace[j].dedupKey
	})

	pool := make([]*node, 0, len(working)+len(grace))
	pool = append(pool, working...)
	pool = append(pool, grace...)

	droppedCap := 0
	if cfg.maxSaved > 0 {
		lookupCap := cfg.maxSaved * 2
		if lookupCap < 500 {
			lookupCap = 500
		}
		if len(pool) > lookupCap {
			droppedCap += len(pool) - lookupCap
			pool = pool[:lookupCap]
		}
	}

	if len(pool) > 0 {
		var needLookup []*node
		for _, n := range pool {
			if n.country == "" || n.country == "UN" {
				needLookup = append(needLookup, n)
			}
		}
		if len(needLookup) > 0 {
			t := time.Now()
			fmt.Printf("Resolving country codes for %d config(s) (reusing %d cached)...\n",
				len(needLookup), len(pool)-len(needLookup))
			resolveCountries(needLookup, cfg.ipinfoToken)
			fmt.Printf("Country lookup completed in %s\n", time.Since(t).Round(time.Millisecond))
		}
	}

	// the country seen through the proxy wins over any IP database guess for the server address
	verified := 0
	for _, n := range pool {
		if n.exitCC != "" {
			n.country = n.exitCC
			verified++
		}
	}
	fmt.Printf("  [exit check] verified=%d of %d nodes\n", verified, len(pool))

	perCC := make(map[string]int)
	var stateNodes, outputNodes []*node
	for _, n := range pool {
		cc := n.country
		if cc == "" {
			cc = "UN"
			n.country = cc
		}
		if cfg.maxSaved > 0 && len(stateNodes) >= cfg.maxSaved {
			droppedCap++
			continue
		}
		// unknown-country nodes are not limited per country
		if cfg.maxPerCountry > 0 && cc != "UN" && perCC[cc] >= cfg.maxPerCountry {
			droppedCap++
			continue
		}
		perCC[cc]++
		stateNodes = append(stateNodes, n)
		if n.misses == 0 || cfg.keepGraceInOutput {
			outputNodes = append(outputNodes, n)
		}
	}
	return outputNodes, stateNodes, droppedCap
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
		li, lj := normLatency(nodes[i].latencyMs), normLatency(nodes[j].latencyMs)
		if li != lj {
			return li < lj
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
	parts := make([]string, len(rows))
	for i, r := range rows {
		parts[i] = fmt.Sprintf("%s=%d", r.k, r.v)
	}
	return strings.Join(parts, ", ")
}

func clamp(v, lo, hi, fallback int) int {
	if v < lo || v > hi {
		return fallback
	}
	return v
}

func maxZero(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func posOr(v, fallback int) int {
	if v <= 0 {
		return fallback
	}
	return v
}

func envStr(k, fb string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fb
}

func envBool(k string, fb bool) bool {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return fb
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fb
	}
	return b
}

func envInt(k string, fb int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return fb
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fb
	}
	return n
}

func normalizeDomainKey(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func isPublicIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsPrivate() &&
		!ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

func isValidHost(h string) bool {
	return h != "" && !strings.ContainsAny(h, " \t\r\n/\\")
}

func parsePort(p string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(p))
	return n, err == nil && n >= 1 && n <= 65535
}

func parseQueryNormalized(raw string) url.Values {
	q, err := url.ParseQuery(strings.ReplaceAll(raw, ";", "&"))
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
	for _, w := range keys {
		for k, vals := range q {
			if strings.EqualFold(k, w) && len(vals) > 0 {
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
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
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
	switch t = strings.ToLower(strings.TrimSpace(t)); t {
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

func needsHostHeader(t string) bool {
	return t == "ws" || t == "httpupgrade" || t == "http"
}

func splitWSEarlyData(rawPath string) (string, int) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "/", 0
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	idx := strings.Index(p, "?")
	if idx == -1 {
		return p, 0
	}
	q := parseQueryNormalized(p[idx+1:])
	n, err := strconv.Atoi(queryGetFold(q, "ed"))
	if err != nil || n <= 0 {
		return p, 0
	}
	for k := range q {
		if strings.EqualFold(k, "ed") {
			q.Del(k)
		}
	}
	if enc := q.Encode(); enc != "" {
		return p[:idx] + "?" + enc, n
	}
	return p[:idx], n
}

func buildUserinfo(id string) *url.Userinfo {
	if u, p, ok := strings.Cut(id, ":"); ok {
		return url.UserPassword(u, p)
	}
	return url.User(id)
}

func lastLine(s, fb string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return fb
}

func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 160))
	return strings.TrimSpace(string(b))
}

func jsonString(m map[string]any, k string) string {
	v, ok := m[k]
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
		return strconv.FormatBool(t)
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
		if line == "" || strings.HasPrefix(line, "#") || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out, nil
}

func loadPrevSeeds(statePath, prevPath string) []prevSeed {
	var seeds []prevSeed
	if statePath != "" {
		if data, err := os.ReadFile(statePath); err == nil {
			var entries []stateEntry
			if err := json.Unmarshal(data, &entries); err == nil {
				for _, e := range entries {
					if uri := strings.TrimSpace(e.URI); uri != "" {
						seeds = append(seeds, prevSeed{
							uri:     uri,
							misses:  maxZero(e.Misses),
							lastOK:  strings.TrimSpace(e.LastOK),
							country: strings.ToUpper(strings.TrimSpace(e.Country)),
						})
					}
				}
			} else {
				fmt.Printf("  [warn] parse %s: %v\n", statePath, err)
			}
		} else if !os.IsNotExist(err) {
			fmt.Printf("  [warn] read %s: %v\n", statePath, err)
		}
	}
	if prevPath != "" {
		if data, err := os.ReadFile(prevPath); err == nil {
			for _, u := range extractV2RayURIs(string(data)) {
				seeds = append(seeds, prevSeed{uri: u})
			}
		} else if !os.IsNotExist(err) {
			fmt.Printf("  [warn] read %s: %v\n", prevPath, err)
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
			req.Header.Set("User-Agent", "v2ray-config-tester/3.1")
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
			fmt.Printf("  [ok]   %s -> %d URIs\n", rawURL, len(uris))
			mu.Lock()
			all = append(all, uris...)
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	return all
}

func extractV2RayURIs(body string) []string {
	if body = strings.TrimSpace(body); body == "" {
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
	if dec, err := decodeBase64Flexible(compact); err == nil {
		return scanV2RayLines(string(dec))
	}
	return nil
}

func scanV2RayLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		l := strings.ToLower(line)
		if strings.HasPrefix(l, "vless://") || strings.HasPrefix(l, "vmess://") || strings.HasPrefix(l, "trojan://") {
			out = append(out, line)
		}
	}
	return out
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func parseAndDedup(seeds []prevSeed, newLines []string, cfg config) ([]*node, []*node, map[string]int) {
	preSeen := make(map[string]bool)
	drops := make(map[string]int)
	var rawPrev, rawNew []*node

	for _, s := range seeds {
		n, _ := parseURI(s.uri, cfg)
		if n == nil || !isValidHost(n.host) || preSeen[n.dedupKey] {
			continue
		}
		preSeen[n.dedupKey] = true
		n.fromPrev, n.prevMisses, n.lastOK = true, s.misses, s.lastOK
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
		domSet := make(map[string]bool)
		var domains []string
		for _, list := range [][]*node{rawPrev, rawNew} {
			for _, n := range list {
				if net.ParseIP(n.host) == nil {
					if k := normalizeDomainKey(n.host); !domSet[k] {
						domSet[k] = true
						domains = append(domains, k)
					}
				}
			}
		}
		if len(domains) > 0 {
			dt := time.Now()
			ipMap := resolveDomainsToIP(domains)
			apply := func(list []*node, dropKey string) []*node {
				out := make([]*node, 0, len(list))
				for _, n := range list {
					if net.ParseIP(n.host) != nil {
						out = append(out, n)
						continue
					}
					ip := ipMap[normalizeDomainKey(n.host)]
					if ip == "" {
						drops[dropKey]++
						continue
					}
					n.applyServer(ip)
					out = append(out, n)
				}
				return out
			}
			rawPrev = apply(rawPrev, "dns_fail_old")
			rawNew = apply(rawNew, "dns_fail")
			fmt.Printf("Domain -> IP: %d/%d resolved in %s\n", len(ipMap), len(domains), time.Since(dt).Round(time.Millisecond))
		}
	}

	seen := make(map[string]bool)
	var prevNodes, newNodes []*node
	for _, n := range rawPrev {
		if !seen[n.dedupKey] {
			seen[n.dedupKey] = true
			prevNodes = append(prevNodes, n)
		}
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
	raw = strings.TrimSpace(raw)
	switch l := strings.ToLower(raw); {
	case strings.HasPrefix(l, "vless://"):
		return parseVLESSOrTrojan(raw, "vless", cfg)
	case strings.HasPrefix(l, "trojan://"):
		return parseVLESSOrTrojan(raw, "trojan", cfg)
	case strings.HasPrefix(l, "vmess://"):
		return parseVMess(raw, cfg)
	default:
		return nil, "bad_scheme"
	}
}

func parseVLESSOrTrojan(raw, proto string, cfg config) (*node, string) {
	if i := strings.Index(raw, "#"); i != -1 {
		raw = raw[:i]
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "bad_fields"
	}
	id := ""
	if u.User != nil {
		id = strings.TrimSpace(u.User.Username())
		if proto == "trojan" {
			if p, ok := u.User.Password(); ok {
				id += ":" + p
			}
		}
	}
	host := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	if id == "" || !isValidHost(host) {
		return nil, "bad_fields"
	}
	if p := net.ParseIP(host); p != nil && !isPublicIP(p) {
		return nil, "bad_fields"
	}
	port := 443
	if ps := strings.TrimSpace(u.Port()); ps != "" {
		var ok bool
		if port, ok = parsePort(ps); !ok {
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
	if (proto == "vless" && sec != "tls" && sec != "xtls") || (proto == "trojan" && sec == "none") {
		return nil, "not_tls"
	}
	transport, ok := normalizeTransport(queryGetFold(q, "type", "net"))
	if !ok {
		return nil, "bad_transport"
	}

	origSNI := queryGetFold(q, "sni", "peer")
	hostHdr := queryGetFold(q, "host")
	if needsHostHeader(transport) && hostHdr == "" {
		if origSNI != "" && net.ParseIP(origSNI) == nil {
			hostHdr = origSNI
		} else if net.ParseIP(host) == nil {
			hostHdr = host
		}
	}
	path := queryGetFold(q, "path")
	svc := queryGetFold(q, "serviceName", "service_name")
	mode := queryGetFold(q, "mode")
	enc, flow := "", ""
	if proto == "vless" {
		enc = queryGetFold(q, "encryption")
		if enc == "" {
			enc = "none"
		}
		if transport == "tcp" {
			flow = queryGetFold(q, "flow")
		}
	}
	alpnRaw := queryGetFold(q, "alpn")
	fp := queryGetFold(q, "fp")

	ins := "0"
	if cfg.allowInsecure {
		ins = "1"
	}
	outQ := url.Values{}
	if enc != "" {
		outQ.Set("encryption", enc)
	}
	outQ.Set("security", "tls")
	outQ.Set("sni", cfg.targetSNI)
	outQ.Set("allowInsecure", ins)
	outQ.Set("insecure", ins)
	outQ.Set("type", transport)
	for k, v := range map[string]string{"host": hostHdr, "path": path, "serviceName": svc, "mode": mode, "flow": flow, "alpn": alpnRaw, "fp": fp} {
		if v != "" {
			outQ.Set(k, v)
		}
	}
	outURL := url.URL{
		Scheme:   proto,
		User:     buildUserinfo(id),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: outQ.Encode(),
	}

	n := &node{
		proto: proto, host: host, port: port, id: id, encryption: enc,
		transport: transport, hostHeader: hostHdr, path: path, serviceName: svc,
		grpcMode: mode, flow: flow, alpn: parseALPN(alpnRaw), fp: fp,
		testSNI: resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI),
	}
	n.applyServer = func(h string) {
		n.host = h
		outURL.Host = net.JoinHostPort(h, strconv.Itoa(port))
		n.dedupKey = fmt.Sprintf("%s|%s|%d|%s|%s|%s|%s|%s", proto, strings.ToLower(h), port, id, transport, strings.ToLower(hostHdr), path, svc)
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
	if i := strings.Index(payload, "#"); i != -1 {
		payload = payload[:i]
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
	if p := net.ParseIP(host); p != nil && !isPublicIP(p) {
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
	if v, err := strconv.Atoi(jsonString(m, "aid")); err == nil && v >= 0 {
		aid = v
	}
	scy := strings.ToLower(jsonString(m, "scy"))
	switch scy {
	case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305":
	default:
		scy = "auto"
	}
	origSNI := jsonString(m, "sni")
	hostHdr := jsonString(m, "host")
	if needsHostHeader(transport) && hostHdr == "" {
		if origSNI != "" && net.ParseIP(origSNI) == nil {
			hostHdr = origSNI
		} else if net.ParseIP(host) == nil {
			hostHdr = host
		}
	}
	hdrType := jsonString(m, "type")
	if hdrType == "" {
		hdrType = "none"
	}
	path := jsonString(m, "path")
	svc := ""
	if transport == "grpc" {
		svc = path
	}
	alpnRaw, fp := jsonString(m, "alpn"), jsonString(m, "fp")
	ins := "0"
	if cfg.allowInsecure {
		ins = "1"
	}

	n := &node{
		proto: "vmess", host: host, port: port, id: uuid, alterID: aid, security: scy,
		transport: transport, headerType: hdrType, hostHeader: hostHdr, path: path,
		serviceName: svc, alpn: parseALPN(alpnRaw), fp: fp,
		testSNI: resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI),
	}
	n.applyServer = func(h string) {
		n.host = h
		n.dedupKey = fmt.Sprintf("vmess|%s|%d|%s|%s|%s|%s|%s", strings.ToLower(h), port, uuid, transport, strings.ToLower(hostHdr), path, svc)
	}
	n.rewriteURI = func(label string) string {
		out := map[string]string{
			"v": "2", "ps": label, "add": n.host, "port": strconv.Itoa(n.port),
			"id": n.id, "aid": strconv.Itoa(n.alterID), "scy": n.security,
			"net": n.transport, "type": n.headerType, "host": n.hostHeader,
			"path": n.path, "tls": "tls", "sni": cfg.targetSNI,
			"allowInsecure": ins, "insecure": ins,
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
	mkRes := func(addr string) *net.Resolver {
		return &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: dnsTimeout}
				return d.DialContext(ctx, "udp", addr)
			},
		}
	}
	resolvers := []*net.Resolver{net.DefaultResolver, mkRes("1.1.1.1:53"), mkRes("8.8.8.8:53")}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, dnsConcurrency)
	for _, dom := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			for _, r := range resolvers {
				if ip := lookupBestIP(d, r); ip != "" {
					mu.Lock()
					out[normalizeDomainKey(d)] = ip
					mu.Unlock()
					return
				}
			}
		}(dom)
	}
	wg.Wait()
	return out
}

func lookupBestIP(host string, resolver *net.Resolver) string {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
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

func testAllNodes(nodes []*node, cfg config, conc int, tcpTO, to time.Duration, stopAfter int, baseStats, ytStats *failStats) []*node {
	if len(nodes) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	portSlots := make(chan int, conc)
	for i := 0; i < conc; i++ {
		portSlots <- baseListenPort + i
	}
	jobs := make(chan *node)
	go func() {
		defer close(jobs)
		for _, n := range nodes {
			select {
			case jobs <- n:
			case <-ctx.Done():
				return
			}
		}
	}()

	var working []*node
	var mu sync.Mutex
	var tested, okCount atomic.Int64
	var wg sync.WaitGroup
	total := int64(len(nodes))

	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				if stopAfter > 0 && okCount.Load() >= int64(stopAfter) {
					return
				}
				lp := <-portSlots
				lat, ok := testSingleNode(n, lp, cfg, tcpTO, to, baseStats, ytStats)
				portSlots <- lp
				if ok {
					n.latencyMs = lat
					c := okCount.Add(1)
					mu.Lock()
					working = append(working, n)
					mu.Unlock()
					if stopAfter > 0 && c >= int64(stopAfter) {
						cancel()
					}
				}
				if d := tested.Add(1); d%100 == 0 || d == total {
					fmt.Printf("Progress: %d/%d tested | passed: %d\n", d, total, okCount.Load())
				}
			}
		}()
	}
	wg.Wait()
	return working
}

func buildSingBoxConfig(n *node, localPort int, cfg config) ([]byte, error) {
	tlsCfg := map[string]any{"enabled": true, "insecure": cfg.allowInsecure}
	if n.testSNI != "" {
		tlsCfg["server_name"] = n.testSNI
	}
	if len(n.alpn) > 0 {
		tlsCfg["alpn"] = n.alpn
	}
	ob := map[string]any{
		"type": n.proto, "tag": "proxy", "server": n.host, "server_port": n.port, "tls": tlsCfg,
	}
	switch n.proto {
	case "vless":
		ob["uuid"] = n.id
		if n.flow != "" && n.transport == "tcp" {
			ob["flow"] = n.flow
		}
	case "vmess":
		ob["uuid"], ob["security"], ob["alter_id"] = n.id, n.security, n.alterID
	case "trojan":
		ob["password"] = n.id
	default:
		return nil, fmt.Errorf("unsupported proto: %s", n.proto)
	}
	switch n.transport {
	case "ws":
		cleanPath, maxED := splitWSEarlyData(n.path)
		ws := map[string]any{"type": "ws", "path": cleanPath}
		if maxED > 0 {
			ws["max_early_data"] = maxED
			ws["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if n.hostHeader != "" {
			ws["headers"] = map[string]string{"Host": n.hostHeader}
		}
		ob["transport"] = ws
	case "grpc":
		g := map[string]any{"type": "grpc"}
		if n.serviceName != "" {
			g["service_name"] = n.serviceName
		}
		ob["transport"] = g
	case "httpupgrade":
		hu := map[string]any{"type": "httpupgrade"}
		if n.path != "" {
			hu["path"] = n.path
		}
		if n.hostHeader != "" {
			hu["host"] = n.hostHeader
		}
		ob["transport"] = hu
	case "http":
		ht := map[string]any{"type": "http"}
		if n.path != "" {
			ht["path"] = n.path
		}
		if n.hostHeader != "" {
			ht["host"] = []string{n.hostHeader}
		}
		ob["transport"] = ht
	}
	return json.Marshal(map[string]any{
		"log":       map[string]any{"level": "warn", "timestamp": false},
		"inbounds":  []map[string]any{{"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": localPort}},
		"outbounds": []map[string]any{ob},
	})
}

func testSingleNode(n *node, localPort int, cfg config, tcpTO, to time.Duration, baseStats, ytStats *failStats) (int64, bool) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(n.host, strconv.Itoa(n.port)), tcpTO)
	if err != nil {
		baseStats.tcpErr.Add(1)
		baseStats.addSample("tcp", err.Error())
		return 0, false
	}
	conn.Close()

	rawJSON, err := buildSingBoxConfig(n, localPort, cfg)
	if err != nil {
		baseStats.startErr.Add(1)
		baseStats.addSample("config", err.Error())
		return 0, false
	}
	tmp, err := os.CreateTemp("", "sb-*.json")
	if err != nil {
		baseStats.startErr.Add(1)
		return 0, false
	}
	tmpPath := tmp.Name()
	_, wErr := tmp.Write(rawJSON)
	cErr := tmp.Close()
	defer os.Remove(tmpPath)
	if wErr != nil || cErr != nil {
		baseStats.startErr.Add(1)
		return 0, false
	}

	cmd := exec.Command(cfg.singBoxBin, "run", "-c", tmpPath)
	var procLog bytes.Buffer
	cmd.Stdout, cmd.Stderr = &procLog, &procLog
	if err := cmd.Start(); err != nil {
		baseStats.startErr.Add(1)
		baseStats.addSample("start", err.Error())
		return 0, false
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
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		select {
		case <-exited:
			fb := "sing-box exited early"
			if waitErr != nil {
				fb = waitErr.Error()
			}
			baseStats.startErr.Add(1)
			baseStats.addSample("exit", lastLine(procLog.String(), fb))
			return 0, false
		default:
		}
		if c, err := net.DialTimeout("tcp", listenAddr, 40*time.Millisecond); err == nil {
			c.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		stopProc()
		baseStats.startErr.Add(1)
		baseStats.addSample("listen", lastLine(procLog.String(), "local proxy port timeout"))
		return 0, false
	}

	proxyURL, _ := url.Parse("http://" + listenAddr)
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.testURL, nil)
	if err != nil {
		baseStats.otherErr.Add(1)
		return 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		stopProc()
		baseStats.record("base204", err, 0, procLog.String())
		return 0, false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		stopProc()
		baseStats.record("base204", nil, resp.StatusCode, procLog.String())
		return 0, false
	}
	lat := time.Since(t0).Milliseconds()
	if lat <= 0 {
		lat = 1
	}
	baseStats.passedBase.Add(1)

	n.exitCC = exitCountry(client, cfg.ytTimeout)

	if !cfg.checkYouTube {
		return lat, true
	}
	ytCtx, ytCancel := context.WithTimeout(context.Background(), cfg.ytTimeout)
	defer ytCancel()
	ytReq, err := http.NewRequestWithContext(ytCtx, http.MethodGet, cfg.ytTestURL, nil)
	if err != nil {
		ytStats.otherErr.Add(1)
		return 0, false
	}
	ytReq.Header.Set("User-Agent", ytUserAgent)
	ytResp, err := client.Do(ytReq)
	if err != nil {
		stopProc()
		ytStats.record("youtube", err, 0, procLog.String())
		return 0, false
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
		return 0, false
	}
	return lat, true
}

// exitCountry asks Cloudflare, through the proxy, which country the request came from
func exitCountry(client *http.Client, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if cc, ok := strings.CutPrefix(strings.TrimSpace(line), "loc="); ok && len(cc) == 2 && cc != "XX" && cc != "T1" {
			return cc
		}
	}
	return ""
}

func resolveCountries(nodes []*node, token string) {
	byIP := make(map[string][]*node)
	var ips []string
	for _, n := range nodes {
		ip := n.host
		if net.ParseIP(ip) == nil {
			ip = lookupBestIP(n.host, net.DefaultResolver)
		}
		if ip == "" {
			n.country = "UN"
			continue
		}
		if _, ok := byIP[ip]; !ok {
			ips = append(ips, ip)
		}
		byIP[ip] = append(byIP[ip], n)
	}

	client := &http.Client{Timeout: 8 * time.Second}
	stats := &countryStats{}
	results := make(map[string]string, len(ips))
	var mu sync.Mutex
	// each service has its own switch, so one failing does not disable the others
	var liteDead, stdDead, isDead atomic.Bool
	var countryIsOK atomic.Int64

	lookupAll := func(list []string, workers int, fn func(string) string) []string {
		var missing []string
		var wg sync.WaitGroup
		sem := make(chan struct{}, workers)
		for _, ip := range list {
			wg.Add(1)
			sem <- struct{}{}
			go func(addr string) {
				defer wg.Done()
				defer func() { <-sem }()
				cc := fn(addr)
				mu.Lock()
				defer mu.Unlock()
				if cc == "" {
					missing = append(missing, addr)
				} else {
					results[addr] = cc
				}
			}(ip)
		}
		wg.Wait()
		return missing
	}

	pending := ips
	if token != "" {
		pending = lookupAll(ips, 8, func(ip string) string {
			for try := 0; try < 2 && !liteDead.Load(); try++ {
				u := fmt.Sprintf("https://api.ipinfo.io/lite/%s?token=%s", url.PathEscape(ip), url.QueryEscape(token))
				if cc := lookupIPInfo(client, u, "ipinfo_lite", false, stats, &liteDead); cc != "" {
					stats.ipinfoLiteOK.Add(1)
					return cc
				}
				time.Sleep(500 * time.Millisecond)
			}
			if !stdDead.Load() {
				u := fmt.Sprintf("https://ipinfo.io/%s/json?token=%s", url.PathEscape(ip), url.QueryEscape(token))
				if cc := lookupIPInfo(client, u, "ipinfo_std", true, stats, &stdDead); cc != "" {
					stats.ipinfoStdOK.Add(1)
					return cc
				}
			}
			return ""
		})
	} else {
		fmt.Println("  [country] IPINFO_TOKEN is empty")
	}

	// fallback 1: ip-api batch
	var missing []string
	for i := 0; i < len(pending); i += 100 {
		if i > 0 {
			time.Sleep(4 * time.Second)
		}
		batch := pending[i:min(i+100, len(pending))]
		got := lookupIPAPIBatch(client, batch, stats)
		for _, ip := range batch {
			if cc := got[ip]; cc != "" {
				results[ip] = cc
				stats.ipapiOK.Add(1)
			} else {
				missing = append(missing, ip)
			}
		}
	}

	// fallback 2: country.is (no token needed)
	lookupAll(missing, 4, func(ip string) string {
		if isDead.Load() {
			return ""
		}
		cc := lookupIPInfo(client, "https://api.country.is/"+url.PathEscape(ip), "country.is", true, stats, &isDead)
		if cc != "" {
			countryIsOK.Add(1)
		}
		return cc
	})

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
	fmt.Printf("  [country] unique_ips=%d | resolved=%d | ipinfo_lite=%d | ipinfo_std=%d | ipapi=%d | country.is=%d | nodes_UN=%d\n",
		len(ips), len(results), stats.ipinfoLiteOK.Load(), stats.ipinfoStdOK.Load(), stats.ipapiOK.Load(), countryIsOK.Load(), unresolved)
	for _, s := range stats.snapshot() {
		fmt.Printf("  [country-err] %s\n", s)
	}
}

func lookupIPInfo(client *http.Client, endpoint, src string, preferStd bool, stats *countryStats, authFailed *atomic.Bool) string {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "v2ray-config-tester/3.1")
	resp, err := client.Do(req)
	if err != nil {
		stats.addSample(src, err.Error())
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		authFailed.Store(true)
	}
	if resp.StatusCode != http.StatusOK {
		stats.addSample(src, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, readSnippet(resp.Body)))
		return ""
	}
	var res struct {
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		stats.addSample(src, "json: "+err.Error())
		return ""
	}
	first, second := res.CountryCode, res.Country
	if preferStd {
		first, second = res.Country, res.CountryCode
	}
	if len(first) == 2 {
		return strings.ToUpper(first)
	}
	if len(second) == 2 {
		return strings.ToUpper(second)
	}
	stats.addSample(src, "missing 2-letter country field")
	return ""
}

func lookupIPAPIBatch(client *http.Client, ips []string, stats *countryStats) map[string]string {
	out := make(map[string]string, len(ips))
	payload, err := json.Marshal(ips)
	if err != nil {
		return out
	}
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(3 * time.Second)
		}
		req, err := http.NewRequest(http.MethodPost, "http://ip-api.com/batch?fields=status,query,countryCode,message", bytes.NewReader(payload))
		if err != nil {
			return out
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "v2ray-config-tester/3.1")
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
	for _, p := range []string{cfg.outFile, cfg.outB64File} {
		if d := filepath.Dir(p); d != "." {
			if err := os.MkdirAll(d, 0755); err != nil {
				return err
			}
		}
	}
	lines := make([]string, 0, len(outputNodes))
	counts := make(map[string]int)
	labels := make(map[string]string, len(outputNodes))
	for _, n := range outputNodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		gk := cc + "|" + n.proto + "|" + n.transport
		counts[gk]++
		label := fmt.Sprintf("%s %s %s %02d", cc, strings.ToUpper(n.proto), strings.ToUpper(n.transport), counts[gk])
		labels[n.dedupKey] = label
		lines = append(lines, n.rewriteURI(label))
	}
	plain := strings.Join(lines, "\n")
	if len(lines) > 0 {
		plain += "\n"
	}
	if err := os.WriteFile(cfg.outFile, []byte(plain), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(cfg.outB64File, []byte(base64.StdEncoding.EncodeToString([]byte(plain))), 0644); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.stateFile) == "" {
		return nil
	}
	if d := filepath.Dir(cfg.stateFile); d != "." {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
	}
	entries := make([]stateEntry, 0, len(stateNodes))
	for _, n := range stateNodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		label := labels[n.dedupKey]
		if label == "" {
			label = fmt.Sprintf("%s %s %s", cc, strings.ToUpper(n.proto), strings.ToUpper(n.transport))
		}
		entries = append(entries, stateEntry{
			URI: n.rewriteURI(label), Country: cc, Misses: n.misses, LastOK: n.lastOK, LastCheck: checkTime,
		})
	}
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cfg.stateFile, append(raw, '\n'), 0644)
}
