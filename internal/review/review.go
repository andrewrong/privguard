// Package review lets a language model read the committed text of a repository.
// It takes what was not read yet, withholds every line a rule matches, cuts the
// rest into batches and gives them to the model through its caller (Run). It
// keeps the position and the places the model named in the config directory.
package review

import "github.com/andrewrong/privguard"

// Request says what to collect.
type Request struct {
	Dir  string   // the repository
	From Position // where the last reading stopped; zero: nothing was read
	// Full starts over with the whole tree at HEAD, whatever From says. A
	// reading that was begun this way goes on without it.
	Full bool
	// ContextLines is how many lines before and after a new one go with it, to
	// help understand it. A whole tree and a commit message need none.
	ContextLines int
	Terms        []string // the owner's words lists
	// Vault finds real values (see privguard.LoadVault); nil finds none.
	Vault privguard.ValueFinder
}

// Position is how far a repository was read. The caller stores it.
type Position struct {
	// Done is the last commit that was read completely; "" when there is none,
	// and while a whole tree is being read.
	Done string `json:"done,omitzero"`
	// Target is the commit being read; "" when no reading is unfinished.
	Target string `json:"target,omitzero"`
	// Block and Line count the blocks before the position, and the lines
	// before it in its block.
	Block int `json:"block,omitzero"`
	Line  int `json:"line,omitzero"`
}

// Material is everything to read up to one commit, in an order that depends on
// the start and that commit only.
type Material struct {
	// Blocks are all blocks, those before the position included.
	Blocks []Block
	// Binary and TooLarge name the files that are not in Blocks for that
	// reason, each once. Like Blocks they do not depend on the position.
	Binary, TooLarge []string
	// End is the position once every batch was read.
	End Position

	start Position // of the first line that was not read
	own   address  // of the repository, as origin names it
}

// Block is the new lines of one file in one commit, or one commit message.
type Block struct {
	Number  int // 1-based
	Commit  string
	Message bool
	Name    string // the path, or WithheldName; "" for a message
	Lines   []Line // the new ones

	path string // of the file, also when Name does not tell it
	// mark is what privguard itself says of the file in the header; nil mostly.
	mark *mark
	// around are the lines of the file, not new ones, that are at most radius
	// lines from a new one.
	around []Line
	radius int
}

// Line is one line with its number in the file or message. Text is
// WithheldLine when a rule matches the line, and else the line with "owner" for
// the account of the repository's own address.
type Line struct {
	Number int
	Text   string

	raw string // the line as it is, also when Text does not tell it
}

// What stands for a line and for a file name that a rule matches.
const (
	WithheldLine = "[withheld]"
	WithheldName = "[withheld name]"
)

// Batch is a part of the material that fits into the limit.
type Batch struct {
	// Text is the lines, each after its number, under a header for each block.
	// It is empty when nothing but unread lines was left.
	Text string
	// Unread are the lines passed over because each is over the limit alone.
	Unread []Place
	// Next is the position once this batch was read.
	Next Position

	rows    []row // for each line of Text
	context bool  // Text holds lines of context
}

// row is what a line of a batch shows: a line of a block, or its header.
type row struct {
	block   *Block
	line    *Line // nil: the header
	context bool  // the line is there only to help understand others
}

// Place is one line of the material.
type Place struct {
	Block  int // Block.Number
	Commit string
	Name   string // Block.Name
	Line   int    // Line.Number
}

// String is the place as it is printed.
func (p Place) String() string { return place(p.Name, p.Commit, p.Line) }
