package review

import (
	"fmt"
	"slices"
)

// Dismiss moves the findings and the parts left out with these IDs from the open
// lists of the repository called name to the dismissed one; an ID that is there
// already may be given again. With an ID that is on no list nothing is changed.
func Dismiss(home, name string, ids []string) error {
	st, err := openStore(home, name)
	if err != nil {
		return err
	}
	defer st.close()
	for i, id := range ids {
		open := slices.ContainsFunc(st.Findings, func(f Finding) bool { return f.ID == id }) ||
			slices.ContainsFunc(st.Unreviewed, func(u Unreviewed) bool { return u.ID == id })
		if !open && !slices.Contains(st.Dismissed, id) {
			// By its position: what was typed need not be an ID, or harmless.
			return fmt.Errorf("argument %d is not the ID of a finding or of a part left out; nothing was dismissed", i+1)
		}
	}
	for _, id := range ids {
		if !slices.Contains(st.Dismissed, id) {
			st.Dismissed = append(st.Dismissed, id)
		}
	}
	st.Findings = slices.DeleteFunc(st.Findings, func(f Finding) bool { return slices.Contains(ids, f.ID) })
	st.Unreviewed = slices.DeleteFunc(st.Unreviewed, func(u Unreviewed) bool { return slices.Contains(ids, u.ID) })
	if len(st.Unreviewed) == 0 {
		st.Unreviewed = nil // the state then holds no member for it
	}
	return st.save()
}
