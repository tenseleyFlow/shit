// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"os"
)

func main() {
	if err := os.WriteFile("b", []byte("new\n"), 0600); err != nil {
		panic(err)
	}
}
