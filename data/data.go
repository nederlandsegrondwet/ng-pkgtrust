// Package data embeds reference data shipped inside the binary.
package data

import _ "embed"

// Popular is the list of well-known packages used by the typosquat check.
//
//go:embed popular.txt
var Popular string
