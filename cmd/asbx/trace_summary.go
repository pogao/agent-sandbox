package main

import (
	"fmt"
	"os"

	"github.com/pogao/agent-sandbox/internal/event"
)

const summaryUsage = "trace summary TRACE"

func traceSummary(args []string) error {
	paths, err := parse(newFlags(summaryUsage), summaryUsage, args)
	if err != nil {
		return err
	}
	if len(paths) != 1 {
		return usageError(summaryUsage)
	}
	t, err := event.ReadFile(paths[0])
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(os.Stdout, event.Summary(t))
	return err
}
