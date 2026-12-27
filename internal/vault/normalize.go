package vault

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	// currencyRE is a currency symbol, with its country letters ("HK$"), or a
	// currency code, before or after a number.
	currencyRE = regexp.MustCompile(`(?i)^(?:[A-Z]{0,3}\p{Sc}|` + currencyCodes + `)|(?:\p{Sc}|` + currencyCodes + `|人民币|[美港]?元)$`)
	// numberRE is a number without thousands separators; its digits may stand
	// in groups of any size, as those of a card number do.
	numberRE = regexp.MustCompile(`^(?:\d+(?:[ _-]+\d+)*(?:\.\d*)?|\.\d+)$`)
	// thousandsRE is a number with thousands separators that numberRE does not
	// allow. A comma may also stand between two numbers, so the groups count.
	thousandsRE = regexp.MustCompile(`^\d{1,3}(?:(?:,\d{3})+|(?:['’]\d{3})+)(?:\.\d*)?$`)
	idRE        = regexp.MustCompile(`^[0-9A-Z]+$`)

	idSeparators = strings.NewReplacer(" ", "", "-", "", "_", "")
)

// minDigits is how many significant digits a value needs: a shorter one is
// found in too many places by chance.
const minDigits = 6

const (
	currencyCodes = `(?:USDT|USDC|USD|CNY|CNH|RMB|HKD|EUR|GBP|JPY|KRW|TWD|SGD|AUD|NZD|CAD|CHF|SEK|NOK|DKK|INR|THB|MYR|IDR|PHP|VND|RUB|BRL|MXN|ZAR|AED|SAR|BTC|ETH)`
	// signs are what a number may have at its ends besides a currency: a sign,
	// or the parentheses of a negative amount.
	signs = " +-\u2212()（）"
)

// normalize is the canonical writing of the value text: a number as a plain
// decimal without sign, or an id in upper case without separators. It is false
// for a text that is neither, or that has fewer than minDigits significant
// digits: zeros at either end of a number do not count, those of an id do.
func normalize(text string) (string, bool) {
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, text)
	if number := bare(text); numberRE.MatchString(number) || thousandsRE.MatchString(number) {
		plain := decimal(number)
		return plain, countDigits(strings.Trim(strings.Replace(plain, ".", "", 1), "0")) >= minDigits
	}
	id := strings.ToUpper(idSeparators.Replace(text))
	return id, idRE.MatchString(id) && countDigits(id) >= minDigits
}

func countDigits(text string) int {
	n := 0
	for i := range len(text) {
		if '0' <= text[i] && text[i] <= '9' {
			n++
		}
	}
	return n
}

// bare is text without the signs and currencies around it.
func bare(text string) string {
	// Most candidates start and end with a digit: there is nothing to remove.
	if text != "" && allDigits(text[:1]) && allDigits(text[len(text)-1:]) {
		return text
	}
	for {
		next := currencyRE.ReplaceAllString(strings.Trim(text, signs), "")
		if next == text {
			return text
		}
		text = next
	}
}

// decimal writes a number numberRE or thousandsRE accepts without separators
// and without the zeros that do not change it.
func decimal(number string) string {
	plain := strings.Map(func(r rune) rune {
		if r == '.' || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, number)
	whole, fraction, _ := strings.Cut(plain, ".")
	whole, fraction = strings.TrimLeft(whole, "0"), strings.TrimRight(fraction, "0")
	if fraction == "" {
		return whole
	}
	return whole + "." + fraction
}
