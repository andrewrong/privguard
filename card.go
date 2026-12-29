package privguard

import (
	"github.com/andrewrong/privguard/internal/card"
	"github.com/andrewrong/privguard/internal/escape"
)

// The card rule (P2): a number with the first digits, the length and the Luhn
// check digit of a card scheme, standing alone. Few false reports matter more
// than rare cards: Visa numbers of 13 and 19 digits are not recognised.

const cardKind = "card-number"

func cardRule() rule {
	return rule{rule: RuleIdentity, kind: cardKind, re: card.Starts, pre: hasPhoneDigits, span: cardSpan, read: escape.BeforeNumber, published: publishedCard}
}

// cardSpan is the card number that starts at the digits of m, if one does and
// it is no published test number.
func cardSpan(line string, m []int) (int, int, bool) {
	end, test, ok := card.Read(line, m[0])
	return m[0], end, ok && !test
}

// publishedCard is the published test number that starts at the digits of m.
func publishedCard(line string, m []int) (int, int, bool) {
	end, test, _ := card.Read(line, m[0])
	return m[0], end, test
}
