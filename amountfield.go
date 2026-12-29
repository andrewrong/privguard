package privguard

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/andrewrong/privguard/internal/fieldname"
)

// Public financial data holds amounts of eleven digits that start like a
// mobile number. The phone rule lets such a number through only where the line
// itself shows that it is the value of a JSON amount field.

// moneyWords and moneyChinese are the words of a key that make it an
// amount; the Chinese ones count anywhere in the key.
var (
	moneyWords = []string{"revenue", "revenues", "equity", "plant", "amount", "amounts", "amt", "asset", "assets",
		"liability", "liabilities", "cash", "capex", "income", "profit", "cost", "costs", "debt", "debts", "balance"}
	moneyChinese = []string{"金额", "营收", "收入", "资产", "负债", "利润", "成本", "余额"}
)

// contactWords are the words of a key that say its value may reach or identify
// a person: they win over an amount word.
var (
	contactWords = []string{"phone", "phones", "phonenumber", "phoneno", "tel", "tels", "telno", "telephone",
		"mobile", "mobiles", "mobileno", "cell", "cellphone", "fax", "sms", "whatsapp", "wechat", "msisdn",
		"contact", "contacts", "call", "calls", "hotline", "user", "users", "userid", "uid", "customer",
		"customers", "owner", "owners", "person", "persons", "id", "ids", "number", "numbers", "no"}
	contactChinese = []string{"电话", "手机", "联系", "号码", "热线", "传真", "微信", "客户"}
)

// maxContactWord is the length of the longest of contactWords.
const maxContactWord = len("phonenumber")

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
		if i > 0 && at(i-1) != "{" && at(i-1) != "," || !strings.HasPrefix(at(i), `"`) || at(i+1) != ":" || !amountKey(strings.Trim(at(i), `"`)) || contactKey(strings.Trim(at(i), `"`)) {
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

// amountKey compares whole words. A key with an escape is not read.
func amountKey(key string) bool {
	return !strings.Contains(key, `\`) &&
		(slices.ContainsFunc(moneyChinese, func(w string) bool { return strings.Contains(key, w) }) ||
			slices.ContainsFunc(strings.Fields(key), func(part string) bool {
				return slices.ContainsFunc(words(part), func(w string) bool { return slices.Contains(moneyWords, strings.ToLower(w)) })
			}))
}

// contactKey splits the key at everything that is no letter, not only where
// words does, so that "amount.phone" and "tel2" are seen.
func contactKey(key string) bool {
	var ws []string
	for _, part := range strings.FieldsFunc(key, func(r rune) bool { return !unicode.IsLetter(r) }) {
		ws = append(ws, words(part)...)
	}
	return fieldname.IsID(key) || hasContactWord(ws) ||
		slices.ContainsFunc(contactChinese, func(w string) bool { return strings.Contains(key, w) })
}

// hasContactWord reports whether a word of ws, or several neighbours written
// together, is a contact word: "WhatsApp" is split into "Whats" and "App".
func hasContactWord(ws []string) bool {
	for i := range ws {
		joined := ""
		for _, w := range ws[i:] {
			joined += strings.ToLower(w)
			if slices.Contains(contactWords, joined) {
				return true
			}
			if len(joined) >= maxContactWord {
				break
			}
		}
	}
	return false
}
