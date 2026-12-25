//go:build e2e

// Command driver downloads the Playwright driver without starting it, so that
// its files can be verified before their first use.
package main

import (
	"log"

	"github.com/mxschmitt/playwright-go"
)

func main() {
	driver, err := playwright.NewDriver(&playwright.RunOptions{})
	if err != nil {
		log.Fatal(err)
	}
	if err := driver.DownloadDriver(); err != nil {
		log.Fatal(err)
	}
}
