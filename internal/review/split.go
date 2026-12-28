package review

// A batch the model answers badly is asked about again in two halves, and so
// are they, at most maxSplit times: to an eighth of it.
const maxSplit = 3

// piece is a part of a batch that was answered badly: the next Lines new lines,
// after those of the pieces before it, halved Level times.
type piece struct {
	Lines int `json:"lines"`
	Level int `json:"level"`
}

// consume is what is left of queue once the first lines of it were dealt with.
// The first piece holds more than that when a batch could not take all of it.
func consume(queue []piece, lines int) []piece {
	if len(queue) == 0 || lines >= queue[0].Lines {
		if len(queue) <= 1 {
			return nil // the state then holds no member for it
		}
		return queue[1:]
	}
	return append([]piece{{queue[0].Lines - lines, queue[0].Level}}, queue[1:]...)
}

// halve replaces the first lines of queue, halved level times before, by two
// pieces of half the size.
func halve(queue []piece, lines, level int) []piece {
	half := (lines + 1) / 2
	return append([]piece{{half, level + 1}, {lines - half, level + 1}}, consume(queue, lines)...)
}
