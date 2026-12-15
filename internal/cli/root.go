package cli

import (
	"io"
	"os"

	"github.com/spf13/cobra"
)

type Streams struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

func NewRootCommand(streams Streams) *cobra.Command {
	return newRootCommand(streams, defaultEnvironment())
}

func newRootCommand(streams Streams, env environment) *cobra.Command {
	streams = normalizeStreams(streams)

	command := &cobra.Command{
		Use:          "stackradar",
		Short:        "StackRadar dependency evidence uploader",
		Long:         "StackRadar dependency evidence uploader for CI environments, and a client for the StackRadar API.",
		SilenceUsage: true,
	}

	command.SetOut(streams.Out)
	command.SetErr(streams.Err)
	command.AddCommand(newBundleCommand(streams))
	command.AddCommand(newVersionCommand(streams))
	command.AddCommand(newUploadCommand(streams))
	command.AddCommand(newSBOMCommand(streams))
	command.AddCommand(newAuthCommand(streams, env))
	command.AddCommand(newOrgsCommand(streams, env))
	command.AddCommand(newMembersCommand(streams, env))

	return command
}

func normalizeStreams(streams Streams) Streams {
	if streams.In == nil {
		streams.In = os.Stdin
	}

	if streams.Out == nil {
		streams.Out = os.Stdout
	}

	if streams.Err == nil {
		streams.Err = os.Stderr
	}

	return streams
}
