package review

import (
	"fmt"
	"slices"
)

// Dismiss moves the findings with these IDs from the open list of the
// repository called name to the dismissed one; an ID that is there already may
// be given again. With an ID that is on neither list nothing is changed.
func Dismiss(home, name string, ids []string) error {
	st, err := openStore(home, name)
	if err != nil {
		return err
	}
	defer st.close()
	for i, id := range ids {
		open := slices.ContainsFunc(st.Findings, func(f Finding) bool { return f.ID == id })
		if !open && !slices.Contains(st.Dismissed, id) {
			// By its position: what was typed need not be an ID, or harmless.
			return fmt.Errorf("argument %d is not the ID of a finding; nothing was dismissed", i+1)
		}
	}
	for _, id := range ids {
		if !slices.Contains(st.Dismissed, id) {
			st.Dismissed = append(st.Dismissed, id)
		}
	}
	st.Findings = slices.DeleteFunc(st.Findings, func(f Finding) bool { return slices.Contains(ids, f.ID) })
	return st.save()
}
