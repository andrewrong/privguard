package privguard

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Public financial data holds amounts of eleven digits that start like a
// mobile number. The phone rule lets such a number through only where the line
// itself shows that it is the value of a JSON amount field.

// moneyWords and moneyChinese are the words of a key that make it an amount;
// qualifierWords and qualifierChinese may stand beside them. A key may hold no
// word outside these lists: what is not known may name a person or a way to
// reach one, so no such word is to be added. analyst, stockholders and
// shareholders can name people and are listed all the same: as qualifiers they
// count only beside an amount word.
var (
	moneyWords = []string{"revenue", "revenues", "equity", "plant", "amount", "amounts", "amt", "asset", "assets",
		"liability", "liabilities", "cash", "capex", "income", "profit", "cost", "costs", "debt", "debts", "balance"}
	moneyChinese = []string{"金额", "营收", "收入", "资产", "负债", "利润", "成本", "余额"}

	qualifierWords = []string{"gross", "net", "total", "analyst", "operating", "current", "annual", "quarterly",
		"stockholders", "shareholders", "consolidated", "estimated", "reported", "equivalents", "ppe"}
	qualifierChinese = []string{"总", "净", "合计", "总计", "营业", "年度", "季度", "预计", "元", "万元", "亿元", "百万元"}
)

var jsonTokenRE = regexp.MustCompile(`^(?:[ \t\r]+|"(?:[^"\\]|\\.)*"|` + jsonNumber + `|[{}\[\],:]|true|false|null)`)

const jsonNumber = `-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?`

var digitStringRE = regexp.MustCompile(`^"` + jsonNumber + `"$`)

type jsonToken struct {
	text string
	s    int // offset in the line
}

// jsonTokens splits line into JSON tokens, without the white space; nil when
// the line holds anything else: code, prose, CSV and escaped JSON are not read.
func jsonTokens(line string) []jsonToken {
	var out []jsonToken
	for i := 0; i < len(line); {
		t := jsonTokenRE.FindString(line[i:])
		if t == "" {
			return nil
		}
		if strings.TrimLeft(t, " \t\r") != "" {
			out = append(out, jsonToken{t, i})
		}
		i += len(t)
	}
	return out
}

// amountValues is the check of the hits of one line: whether line[s:e] is
// eleven digits that are the whole value of an amount field.
func amountValues(line string) func(s, e int) bool {
	allowed := map[int]bool{} // by the offset of the first digit
	toks := jsonTokens(line)
	at := func(i int) string {
		if i < 0 || i >= len(toks) {
			return ""
		}
		return toks[i].text
	}
	for i := 0; i+2 < len(toks); i++ {
		if i > 0 && at(i-1) != "{" && at(i-1) != "," || !strings.HasPrefix(at(i), `"`) || at(i+1) != ":" || !amountKey(strings.Trim(at(i), `"`)) {
			continue
		}
		first, last := i+2, i+2
		end := i + 3 // the token after the value
		if at(first) == "[" {
			first++
			for last = first; isJSONNumber(at(last)) && at(last+1) == ","; last += 2 {
			}
			if !isJSONNumber(at(last)) || at(last+1) != "]" {
				continue
			}
			end = last + 2
		}
		if t := at(end); t != "" && t != "," && t != "}" && t != "]" {
			continue
		}
		for j := first; j <= last; j += 2 {
			off := toks[j].s
			if strings.HasPrefix(at(j), `"`) {
				off++
			}
			if len(strings.Trim(at(j), `"`)) == mobileLen {
				allowed[off] = true
			}
		}
	}
	return func(s, e int) bool { return e-s == mobileLen && allowed[s] }
}

// isJSONNumber reports that t is a number, quoted or not.
func isJSONNumber(t string) bool {
	return digitStringRE.MatchString(`"` + strings.Trim(t, `"`) + `"`)
}

// amountKey reports that every word of the key is known and one of them is an
// amount word.
func amountKey(key string) bool {
	amount := false
	for _, part := range strings.FieldsFunc(key, isKeySeparator) {
		for _, run := range scriptRuns(part) {
			if first, _ := utf8.DecodeRuneInString(run); unicode.Is(unicode.Han, first) {
				known, money := chineseWords(run)
				if !known {
					return false
				}
				amount = amount || money
				continue
			}
			for _, w := range words(run) {
				switch w = strings.ToLower(w); {
				case slices.Contains(moneyWords, w):
					amount = true
				case !slices.Contains(qualifierWords, w):
					return false
				}
			}
		}
	}
	return amount
}

// isKeySeparator: words splits at underscores, hyphens and changes of case.
func isKeySeparator(r rune) bool { return strings.ContainsRune(" ()（）", r) }

// scriptRuns cuts s where Chinese meets anything else.
func scriptRuns(s string) []string {
	var out []string
	start, han := 0, false
	for i, r := range s {
		if h := unicode.Is(unicode.Han, r); i > 0 && h != han {
			out, start = append(out, s[start:i]), i
			han = h
		} else if i == 0 {
			han = h
		}
	}
	return append(out, s[start:])
}

// chineseWords reports whether run is made of listed words only, and whether
// one of them is an amount word.
func chineseWords(run string) (known, money bool) {
	// read[i] and paid[i]: run[:i] is made of words, without or with an
	// amount word.
	read, paid := make([]bool, len(run)+1), make([]bool, len(run)+1)
	read[0] = true
	for i := range run {
		if !read[i] && !paid[i] {
			continue
		}
		for _, w := range moneyChinese {
			if strings.HasPrefix(run[i:], w) {
				paid[i+len(w)] = true
			}
		}
		for _, w := range qualifierChinese {
			if strings.HasPrefix(run[i:], w) {
				read[i+len(w)] = read[i+len(w)] || read[i]
				paid[i+len(w)] = paid[i+len(w)] || paid[i]
			}
		}
	}
	return read[len(run)] || paid[len(run)], paid[len(run)]
}
