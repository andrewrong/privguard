package review

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
)

// Finding is a line the model named that the owner has not dealt with yet. It
// holds neither the line nor anything the model wrote.
type Finding struct {
	// ID stays the same when the line moves or the model gives another reason.
	ID string `json:"id"`
	// File is the path, or WithheldName; "" for a commit message.
	File   string `json:"file,omitempty"`
	Line   int    `json:"line"` // in Commit
	Commit string `json:"commit"`
	Code   string `json:"code"`
}

// String names the place and the reason.
func (f Finding) String() string {
	return fmt.Sprintf("%s: %s: %s [%s]", f.Place(), f.Code, reasons[f.Code], f.ID)
}

// Place is where the line was found.
func (f Finding) Place() string { return place(f.File, f.Commit, f.Line) }

// place is a line of the file name, or of the message of commit when name is "".
func place(name, commit string, line int) string {
	if name == "" {
		return fmt.Sprintf("commit:%s:%d", short(commit), line)
	}
	return fmt.Sprintf("%s@%s:%d", shown(name), short(commit), line)
}

// idLength is the number of hexadecimal digits of an ID.
const idLength = 8

var idRE = regexp.MustCompile(`^[0-9a-f]{8}$`)

// lineID is the ID of a line of the file path ("" for a commit message).
func lineID(key []byte, path, line string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(path + "\x00" + line)) // no path holds a zero byte
	return hex.EncodeToString(mac.Sum(nil))[:idLength]
}
