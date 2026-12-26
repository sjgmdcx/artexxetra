package event

import "errors"

// ErrLeftOut marks a line that a parser read and had no use for, as most lines
// of a system log are. Any other error means the line could not be read.
var ErrLeftOut = errors.New("left out")

type leftOut string

func (l leftOut) Error() string        { return string(l) }
func (l leftOut) Is(target error) bool { return target == ErrLeftOut }

// LeftOut is the error for a line that is of no use, saying why.
func LeftOut(why string) error { return leftOut(why) }
