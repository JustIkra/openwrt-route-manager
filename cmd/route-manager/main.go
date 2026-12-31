package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/JustIkra/openwrt-route-manager/internal/manager"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "route-manager:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, w io.Writer) error {
	flags := flag.NewFlagSet("route-manager", flag.ContinueOnError)
	flags.SetOutput(w)
	path := flags.String("config", "", "path to the route policy (required)")
	output := flags.String("out", "", "check and write a sing-box file (default: preview only)")
	binary := flags.String("sing-box", "sing-box", "sing-box executable used for check")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("use -config FILE and optionally -out FILE")
	}
	plan, err := manager.Build(ctx, *path)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Nodes %d, groups %d, interfaces %d, routing rules %d\n", plan.Nodes, plan.Groups, plan.Interfaces, plan.Rules)
	if *output == "" {
		fmt.Fprintln(w, "Preview only. No file written or sing-box check run.")
		return nil
	}
	if err := plan.WriteChecked(ctx, *binary, *output); err != nil {
		return err
	}
	fmt.Fprintln(w, "sing-box check passed. Configuration written.")
	return nil
}
