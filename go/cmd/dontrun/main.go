// Command dontrun reports every place in a folder or zip where code could run on
// its own. It's a straight port of the Python version in src/dontrun.
package main

import (
	"os"

	"github.com/wubeZ/dontrun/go/internal/dontrun"
)

func main() { os.Exit(dontrun.Run(os.Args[1:])) }
