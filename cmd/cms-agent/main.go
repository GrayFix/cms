// Command cms-agent забирает сертификат из CMS, применяет его локально и
// сообщает статус. Поддерживает разовый запуск и режим -watch.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"cms/internal/agent"
	"cms/internal/version"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// run разбирает флаги и выполняет один цикл или watch.
func run(args []string) int {
	flags := flag.NewFlagSet("cms-agent", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	configPath := flags.String("config", "", "path to agent JSON config")
	watch := flags.Bool("watch", false, "run continuously with the configured interval")
	showVersion := flags.Bool("version", false, "print version")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *showVersion {
		fmt.Println(version.String())
		return exitOK
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "cms-agent: -config is required")
		flags.Usage()
		return exitUsage
	}

	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cms-agent: %v\n", err)
		return exitUsage
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	worker := agent.New(cfg, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *watch {
		if err := worker.RunWatch(ctx); err != nil {
			logger.Error("agent stopped", slog.String("error", err.Error()))
			return exitError
		}
		return exitOK
	}

	if err := worker.RunOnce(ctx); err != nil {
		logger.Error("deployment failed", slog.String("error", err.Error()))
		return exitError
	}
	return exitOK
}
