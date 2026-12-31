package gateway

import (
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

type redactionDetector struct {
	kind    string
	pattern *regexp.Regexp
}

func detectRedaction(kind, pattern string) redactionDetector {
	return redactionDetector{kind, regexp.MustCompile(pattern)}
}

var secretDetectors = []redactionDetector{
	detectRedaction("PRIVATE_KEY", `(?s)-----BEGIN (?:[A-Z0-9 ]{1,64} )?PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:[A-Z0-9 ]{1,64} )?PRIVATE KEY(?: BLOCK)?-----`),
	detectRedaction("API_KEY", `sk-(?:ant-|proj-|or-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}|[a-z]{2,4}_sk_[A-Za-z0-9_-]{20,}|ark-[A-Za-z0-9][A-Za-z0-9_-]{15,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[abposr]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9A-Za-z]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|cf(?:ut|at|k|oat)_[A-Za-z0-9_-]{40,}|v1\.0-[A-Za-z0-9]{16,}-[A-Za-z0-9]{40,}`),
	detectRedaction("PASSWORD", `(?i)\b[\w.-]*(?:pass(?:word|wd|phrase)?|pwd)(?:[_.-][\w.-]*)?(?:\\?["'])?[ \t]*[:=][ \t]*(?:\\?["'])?([^\s"'\x60,;\\]{4,})`),
	detectRedaction("PASSWORD", `[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s@:]+:([^/\s@]+)@`),
	detectRedaction("PASSWORD", `(?:密码|密碼|口令|PIN码|PIN碼|安全码|安全碼|パスワード|暗証番号|비밀번호|비번)[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*)?["'“「]?([^\s"'”」，。;；]{4,})`),
	detectRedaction("SECRET", `(?i)\b[\w.-]*(?:secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)(?:[_.-][\w.-]*)?(?:\\?["'])?[ \t]*[:=][ \t]*(?:\\?["'])?([^\s"'\x60,;\\]{8,})`),
	detectRedaction("SECRET", `(?im)^[ \t]*(?:authorization|cookie)[ \t]*:[ \t]*(\S[^\r\n]{7,})`),
	detectRedaction("SECRET", `(?i)["']key["'][ \t]*[:=][ \t]*["']([A-Za-z0-9._-]{16,})["']`),
	detectRedaction("SECRET", `\b[\w.-]*_(?:KEY|PASS)[ \t]*[:=][ \t]*["']?([^\s"'\x60,;]{8,})`),
	detectRedaction("SECRET", `(?:密钥|密鑰|秘钥|秘鑰|私钥|私鑰|金钥|金鑰|令牌|授权码|授權碼|APIキー|アクセスキー|토큰|비밀키)[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*)?["'“「]?([A-Za-z0-9_/+=~!@#%^&*-]{6,})`),
	detectRedaction("SECRET", `(?i)(?:api[ \t]*key|apikey|token|secret|key)[ \t]*(?:[为為是][ \t]*[:：]?|：)[ \t]*["'“「]?([A-Za-z0-9_/+=~!@#%^&*-]{4,})`),
}

var personalDetectors = []redactionDetector{
	detectRedaction("EMAIL", `[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}`),
	detectRedaction("PHONE", `(?:\+?86[- ]?)?1[3-9]\d{9}`),
	detectRedaction("ID_CARD", `[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]`),
	detectRedaction("BANK_CARD", `[3-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?`),
	detectRedaction("SSN", `\d{3}-\d{2}-\d{4}`),
	detectRedaction("SSN", `(?i:\bssn|\bsocial[ \t]+security(?:[ \t]+(?:number|no\.?|#))?)[ \t]*(?:[:#=：][ \t]*)?(?:is[ \t]+)?["']?(\d{9}|\d{3} \d{2} \d{4})`),
	detectRedaction("PASSPORT", `(?i)(?:\bpassport(?:[ \t]*(?:no\.?|number|num|#))?|护照(?:号码|号)?|護照(?:號碼|号码|番号)?|パスポート(?:番号)?)[ \t]*[:：=]?[ \t]*(?:is[ \t]+|是[ \t]*)?["']?([A-Z0-9]{6,9})\b`),
	detectRedaction("IBAN", `[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)`),
	detectRedaction("BIRTHDAY", `(?i)(?:\bdate[ \t]+of[ \t]+birth|\bbirth[ \t_-]?date|\bbirthday|\bdob\b|\bborn(?:[ \t]+on)?|生日|出生日期|出生年月日)[ \t]*[:：=]?[ \t]*(?:是|为|為)?[ \t]*["']?(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{4}[ \t]*年[ \t]*\d{1,2}[ \t]*月[ \t]*\d{1,2}[ \t]*日?|\d{1,2}[-/.]\d{1,2}[-/.]\d{4})`),
	detectRedaction("MAC", `(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}`),
	detectRedaction("IP", `(?:\d{1,3}\.){3}\d{1,3}`),
}

func (c redactionConfig) detectors() []redactionDetector {
	var out []redactionDetector
	if c.Secrets {
		out = append(out, secretDetectors...)
	}
	if c.Personal {
		for _, detector := range personalDetectors {
			enabled, ok := c.Categories[strings.ToLower(detector.kind)]
			if !ok {
				enabled = detector.kind != "IP"
			}
			if enabled {
				out = append(out, detector)
			}
		}
	}
	for _, rule := range c.Rules {
		pattern := rule.Regex
		if rule.Prefix != "" {
			pattern = regexp.QuoteMeta(rule.Prefix) + "[a-zA-Z0-9_-]{8,}"
		}
		out = append(out, detectRedaction(rule.Kind, pattern))
	}
	for _, word := range c.Words {
		pattern := regexp.QuoteMeta(word)
		if c.IgnoreCase {
			pattern = "(?i)" + pattern
		}
		out = append(out, detectRedaction("TERM", pattern))
	}
	return out
}

func redactionWordChar(r rune) bool { return unicode.IsDigit(r) || unicode.IsLetter(r) || r == '_' }

func redactionValid(kind, text string, start, end int, whole bool) bool {
	value := text[start:end]
	left, _ := utf8.DecodeLastRuneInString(text[:start])
	right, _ := utf8.DecodeRuneInString(text[end:])
	switch kind {
	case "TERM":
		return !whole || !redactionWordChar(left) && !redactionWordChar(right)
	case "SECRET", "PASSWORD":
		return !strings.HasPrefix(value, "$") && !strings.HasPrefix(value, "{{")
	case "EMAIL":
		local, host, _ := strings.Cut(strings.ToLower(value), "@")
		if local == "git" || strings.Contains(local, "noreply") {
			return false
		}
		for _, suffix := range []string{"example.com", "example.net", "example.org", "localhost", "invalid", "test", "example", "svg", "js", "css", "json", "jpg", "txt", "png", "pdf", "zip", "md"} {
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return false
			}
		}
	case "PHONE", "SSN", "ID_CARD", "BANK_CARD":
		if unicode.IsDigit(left) || unicode.IsDigit(right) {
			return false
		}
		digits := strings.NewReplacer(" ", "", "-", "").Replace(value)
		switch kind {
		case "SSN":
			return len(digits) == 9 && digits[:3] != "000" && digits[:3] != "666" && digits[0] != '9' && digits[3:5] != "00" && digits[5:] != "0000"
		case "ID_CARD":
			sum := 0
			for i, n := range []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2} {
				sum += n * int(value[i]-'0')
			}
			return strings.ToUpper(value)[17] == "10X98765432"[sum%11]
		case "BANK_CARD":
			sum := 0
			for i := range digits {
				n := int(digits[len(digits)-1-i] - '0')
				if i%2 == 1 {
					n *= 2
					if n > 9 {
						n -= 9
					}
				}
				sum += n
			}
			return len(digits) >= 13 && len(digits) <= 19 && sum%10 == 0
		}
	case "IBAN":
		digits := strings.ReplaceAll(value, " ", "")
		if len(digits) < 15 || len(digits) > 34 {
			return false
		}
		remainder := 0
		for _, r := range digits[4:] + digits[:4] {
			if r >= 'A' {
				remainder = (remainder*100 + int(r-'A') + 10) % 97
			} else {
				remainder = (remainder*10 + int(r-'0')) % 97
			}
		}
		return remainder == 1
	case "PASSPORT":
		return strings.IndexFunc(value, unicode.IsDigit) >= 0
	case "IP":
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.IsPrivate() || !ip.IsGlobalUnicast() || left == '.' || right == '.' || unicode.IsDigit(left) || unicode.IsDigit(right) {
			return false
		}
		b := ip.As4()
		if b[0] == 0 || b[0] >= 224 || b[0] == 100 && b[1] >= 64 && b[1] <= 127 || strings.HasPrefix(value, "192.0.2.") || strings.HasPrefix(value, "198.51.100.") || strings.HasPrefix(value, "203.0.113.") {
			return false
		}
		previous := strings.ToLower(text[max(start-12, 0):start])
		return !strings.Contains(previous, "version") && !strings.HasSuffix(previous, "chrome/") && !strings.HasSuffix(previous, "v")
	}
	return true
}

func (d *redaction) isAllowed(kind, value string) bool {
	if len(d.allowed) == 0 {
		return false
	}
	if d.allowed[strings.ToLower(value)] || d.allowed[strings.ToLower(d.tag(kind, value))] {
		return true
	}
	if !slices.Contains([]string{"TERM", "SECRET", "PHONE", "EMAIL", "IP", "MAC", "SSN", "BANK_CARD", "ID_CARD", "BIRTHDAY", "IBAN", "PASSPORT"}, kind) {
		return false
	}
	return slices.ContainsFunc(d.wildcard, func(re *regexp.Regexp) bool { return re.MatchString(value) })
}

type redactionSpan struct {
	start, end, priority int
	kind                 string
}

func (d *redaction) maskText(text, forced string) string {
	if text == "" {
		return text
	}
	existing := fullRedactionTag.FindAllStringIndex(text, -1)
	var spans, allowed []redactionSpan
	if forced != "" && (len(text) >= 8 || forced == "PASSWORD" && len(text) >= 4) {
		if len(existing) == 1 && existing[0][0] == 0 && existing[0][1] == len(text) || d.isAllowed(forced, text) {
			return text
		}
		spans = append(spans, redactionSpan{0, len(text), -1, forced})
	}
	for i, detector := range d.detectors {
		re := detector.pattern
		for _, pair := range re.FindAllStringSubmatchIndex(text, 513) {
			if len(pair) > 2 {
				pair = pair[2:]
			}
			start, end := pair[0], pair[1]
			if start < 0 || end <= start || !redactionValid(detector.kind, text, start, end, d.cfg.Whole) {
				continue
			}
			if len(spans) >= 512 {
				d.Blocked = true
				break
			}
			index := sort.Search(len(existing), func(i int) bool { return existing[i][1] > start })
			if index < len(existing) && existing[index][0] < end {
				continue
			}
			span := redactionSpan{start, end, i, detector.kind}
			if d.isAllowed(span.kind, text[start:end]) {
				allowed = append(allowed, span)
			}
			spans = append(spans, span)
		}
	}
	if len(spans) == 0 {
		return text
	}
	sort.SliceStable(spans, func(i, j int) bool {
		a, b := spans[i], spans[j]
		if a.start == b.start {
			return a.end > b.end
		}
		return a.start < b.start
	})
	// Merge overlapping spans before emitting any text. A blocking candidate
	// still blocks the request if a longer match is chosen as the replacement.
	var masks, warnings []redactionSpan
	longest := 0
	for _, span := range spans {
		if slices.ContainsFunc(allowed, func(a redactionSpan) bool { return a.start <= span.start && a.end >= span.end }) {
			continue
		}
		switch d.action(span.kind) {
		case "block":
			d.Blocked = true
		case "warn":
			warnings = append(warnings, span)
			continue
		}
		size := span.end - span.start
		if len(masks) == 0 || masks[len(masks)-1].end <= span.start {
			masks = append(masks, span)
			longest = size
			continue
		}
		last := &masks[len(masks)-1]
		last.end = max(last.end, span.end)
		if size > longest || size == longest && span.priority < last.priority {
			last.kind, last.priority = span.kind, span.priority
			longest = size
		}
	}
	lastWarn := 0
	for _, span := range warnings {
		if span.start < lastWarn || slices.ContainsFunc(masks, func(a redactionSpan) bool { return a.start < span.end && a.end > span.start }) {
			continue
		}
		d.record(span.kind, text[span.start:span.end])
		lastWarn = span.end
	}
	if len(masks) == 0 {
		return text
	}
	var b strings.Builder
	cursor := 0
	for _, span := range masks {
		b.WriteString(text[cursor:span.start])
		b.WriteString(d.record(span.kind, text[span.start:span.end]))
		cursor = span.end
	}
	b.WriteString(text[cursor:])
	return b.String()
}
