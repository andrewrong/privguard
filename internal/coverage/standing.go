package coverage

// standing is how an outcome compares with what is recorded.
type standing int

const (
	passed   standing = iota // recorded as caught, and not missed
	known                    // a known miss that is still one
	improved                 // a known miss that is caught
	failed                   // recorded as caught, and missed
	notRun
	normal // a normal case: it has nothing recorded
)

func (i Item) standing() standing {
	switch {
	case i.Err != "":
		return notRun
	case i.Normal:
		return normal
	case i.Want == KnownMiss && i.Got == Miss:
		return known
	case i.Want == KnownMiss:
		return improved
	case i.Got == Miss:
		return failed
	}
	return passed
}
