//go:build windows

// Command ligend-app is the Ligend client for Windows.
package main

//go:generate go run github.com/tc-hib/go-winres@v0.3.3 make --in winres/winres.json

import (
	"os"

	"github.com/ZakharKutikov/ligend/ligend2/desktop"
)

var version = "2.0.0"

func main() {
	desktop.Run(version, os.Args[1:])
}
