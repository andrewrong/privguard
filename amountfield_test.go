package privguard

import "testing"

// covers: A6
func TestPhoneAmountExceptionIsPerHit(t *testing.T) {
	t.Parallel()
	m := mobile()
	for name, line := range map[string]string{
		"other string": `{"revenue": ` + m + `, "note": "call ` + m + `"}`,
		"other key":    `{"phone": "` + m + `", "revenue": "` + m + `"}`,
		"other number": `{"revenue": ` + m + `, "seen": ` + m + `}`,
	} {
		if n := phoneHits(t, line); n != 1 {
			t.Errorf("%s: %d hit(s), want 1", name, n)
		}
	}
}

// covers: A1
func TestPhoneAllowsAmountFieldInJSON(t *testing.T) {
	t.Parallel()
	m := mobile()
	q := `"` + m + `"`
	for name, line := range map[string]string{
		"number":        `  "revenue": ` + m + `,`,
		"quoted":        `  "totalAssets": ` + q,
		"object":        `{"name": "x", "net_profit": ` + m + `}`,
		"snake":         `{"TOTAL_LIABILITIES":` + m + `}`,
		"kebab":         `{"cash-equivalents": ` + q + `}`,
		"spaced":        `{"Stockholders Equity": ` + m + `}`,
		"acronym":       `{"PPEPlantNet": ` + m + `}`,
		"chinese":       `{"营业收入（元）": ` + q + `}`,
		"array":         `"capex": [` + m + `, -5, 1.5],`,
		"quoted array":  `{"debt": ["1", ` + q + `]}`,
		"two in array":  `{"amount": [` + m + `, ` + m + `]}`,
		"crlf":          `"income": ` + m + ",\r",
		"after a brace": `}, "cost": ` + m + ` }`,
	} {
		if n := phoneHits(t, line); n != 0 {
			t.Errorf("%s: %d hit(s)", name, n)
		}
	}
}

// covers: A2
func TestPhoneContactKeyWinsOverAmountKey(t *testing.T) {
	t.Parallel()
	m := mobile()
	for _, key := range []string{
		"phone_amount", "telAmount", "TELEPHONE-COST", "mobile amount", "cellCash", "fax_cost", "smsRevenue",
		"whatsapp_amount", "wechatIncome", "msisdn_asset", "contactAmount", "call_cost", "hotline_income",
		"user_amount", "customerDebt", "owner_equity_phone", "person_profit", "amount_id", "amountID",
		"userIDs_amount", "cash_number", "phone2_amount", "amount.phone", "amount(tel)", "phonenumber_amount",
		"WhatsAppAmount", "WhatsApp_cost", "WeChatAmount", "weChat_income", "HotLineCost", "HOTLine_debt",
		"cashWhatsApp", "whats_app_amount", "we-chat income", "TelePhoneCost", "MsIsDnAsset", "amount_IDs_total",
		"cash_account", "电话金额", "手机费用金额", "联系人收入", "资产号码", "热线收入",
	} {
		for _, value := range []string{m, `"` + m + `"`, `[1, ` + m + `]`} {
			if n := phoneHits(t, `{"`+key+`": `+value+`}`); n != 1 {
				t.Errorf("%s: %d hit(s), want 1", key, n)
			}
		}
	}
}

// covers: A3
func TestPhoneUnknownKeyRefused(t *testing.T) {
	t.Parallel()
	m := mobile()
	for _, key := range []string{
		"value", "total", "data", "shares", "qty", "costume", "cashier", "incomeless", "plantation", "debtor",
		"equityholder", "preassets", "profitable", "capexplan", "cost2", "",
	} {
		for _, value := range []string{m, `"` + m + `"`, `[` + m + `]`} {
			if n := phoneHits(t, `{"`+key+`": `+value+`}`); n != 1 {
				t.Errorf("%q: %d hit(s), want 1", key, n)
			}
		}
	}
	for name, line := range map[string]string{
		"nearest key":  `{"revenue": {"value": ` + m + `}}`,
		"escaped key":  `{"cash\u7535\u8bdd": ` + m + `}`,
		"value is key": `{"revenue": {"` + m + `": 1}}`,
	} {
		if n := phoneHits(t, line); n != 1 {
			t.Errorf("%s: %d hit(s), want 1", name, n)
		}
	}
}

// covers: A4
func TestPhoneRefusedOutsideAmountField(t *testing.T) {
	t.Parallel()
	m := mobile()
	for name, line := range map[string]string{
		"array opened":     `"revenue": [` + m + `,`,
		"array element":    `    ` + m + `,`,
		"array closed":     `  ` + m + `]`,
		"value next line":  `"revenue":` + "\n  " + m,
		"mixed array":      `{"revenue": [` + m + `, "x"]}`,
		"null in array":    `{"revenue": [null, ` + m + `]}`,
		"nested array":     `{"revenue": [[` + m + `]]}`,
		"csv":              `revenue,` + m + `,2`,
		"csv quoted":       `"revenue",` + m,
		"csv json":         `1,"{""revenue"": ` + m + `}"`,
		"go literal":       `v := map[string]int{"revenue": ` + m + `}`,
		"python literal":   `row = {"revenue": ` + m + `}`,
		"js call":          `save({"revenue": ` + m + `});`,
		"bare key":         `{revenue: ` + m + `}`,
		"single quotes":    `{'revenue': ` + m + `}`,
		"trailing comment": `"revenue": ` + m + `, // note`,
		"prose":            `the "revenue": ` + m + ` was reported`,
		"yaml":             `revenue: ` + m,
		"xml":              `<revenue>` + m + `</revenue>`,
		"xml attribute":    `<row "revenue": ` + m + ` />`,
		"log prefix":       `INFO {"revenue": ` + m + `}`,
		"mixed string":     `{"revenue": "about ` + m + `"}`,
		"padded string":    `{"revenue": " ` + m + `"}`,
		"negative":         `{"revenue": -` + m + `}`,
		"escaped":          `{"body": "{\"revenue\": ` + m + `}"}`,
		"escaped quoted":   `{\"revenue\": \"` + m + `\"}`,
		"not after comma":  `["revenue": ` + m + `]`,
		"two values":       `{"revenue": ` + m + ` 1}`,
		"open string":      `{"revenue": ` + m + `, "note`,
	} {
		if n := phoneHits(t, line); n != 1 {
			t.Errorf("%s: %d hit(s), want 1", name, n)
		}
	}
}

// Existing behaviour that the exception must keep.
func TestPhoneFormattedNumberRefusedInAmountField(t *testing.T) {
	t.Parallel()
	plus := "+"
	for name, v := range map[string]string{
		"spaces":      `"` + mobile(" ") + `"`,
		"dashes":      `"` + mobile("-") + `"`,
		"one dash":    `"139-` + "0000" + `0000"`,
		"plus86":      `"` + plus + "86" + mobile() + `"`,
		"86":          "86" + mobile(),
		"0086":        `"0086` + mobile() + `"`,
		"e164":        `"` + plus + "12025" + `550143"`,
		"in an array": `[1, "` + mobile("-") + `"]`,
	} {
		if n := phoneHits(t, `{"revenue": `+v+`}`); n != 1 {
			t.Errorf("%s: %d hit(s), want 1", name, n)
		}
	}
}

// covers: A1
func TestPhoneAmountKeyNeedsEveryWordKnown(t *testing.T) {
	t.Parallel()
	m := mobile()
	for _, key := range []string{
		"manager_amount", "collectorCash", "recipient income", "shop-revenue", "revenueZq",
		"userrevenue金额", "金额userrevenue", "amount座机", "cash_联络人", "costUser用户",
		"用户收入", "账号余额", "座机成本", "联络人资产", "收入x", "amount.phone", "revenue2", "cost/zq",
	} {
		for _, value := range []string{m, `"` + m + `"`, `[1, ` + m + `]`} {
			if n := phoneHits(t, `{"`+key+`": `+value+`}`); n != 1 {
				t.Errorf("%s: %d hit(s), want 1", key, n)
			}
		}
	}
}

// covers: A2
func TestPhoneAmountKeyWithQualifiersPasses(t *testing.T) {
	t.Parallel()
	m := mobile()
	for _, key := range []string{
		"revenue", "equity", "gross_plant", "analyst_revenue", "net income", "totalAssets", "OPERATING-CASH",
		"current_liabilities", "annualCost", "quarterly_profit", "stockholders_equity", "shareholdersEquity",
		"consolidated_debt", "estimated_capex", "reported_amt", "cash-equivalents", "PPEPlantNet",
		"营业收入", "净利润", "总资产", "合计金额", "年度营业成本", "季度营收", "预计负债", "资产总计",
		"营业收入（元）", "成本(万元)", "total资产", "revenue合计",
	} {
		if n := phoneHits(t, `{"`+key+`": `+m+`}`); n != 0 {
			t.Errorf("%s: %d hit(s)", key, n)
		}
	}
}

// The behaviour before this test: no key without an amount word ever passed.
func TestPhoneQualifierAloneRefused(t *testing.T) {
	t.Parallel()
	m := mobile()
	for _, key := range []string{
		"total", "gross_net", "analyst", "shareholders", "annualReported", "营业", "合计", "元", "年度预计", "total合计",
	} {
		if n := phoneHits(t, `{"`+key+`": `+m+`}`); n != 1 {
			t.Errorf("%s: %d hit(s), want 1", key, n)
		}
	}
}
