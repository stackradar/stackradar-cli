package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/stackradar/stackradar-cli/internal/api"
)

func newOrgsCommand(streams Streams, env environment) *cobra.Command {
	command := &cobra.Command{
		Use:   "orgs",
		Short: "Work with your StackRadar organizations",
		Args:  cobra.NoArgs,
	}
	addAPIURLFlag(command)

	command.AddCommand(newOrgsListCommand(streams, env))

	return command
}

func newOrgsListCommand(streams Streams, env environment) *cobra.Command {
	var asJSON bool

	command := &cobra.Command{
		Use:   "list",
		Short: "List the organizations you belong to",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			access, err := env.apiAccess(command)
			if err != nil {
				return err
			}

			items, err := access.client.Organizations(command.Context())
			if err != nil {
				return access.signInError(err)
			}
			if asJSON {
				return writeJSONItems(streams.Out, items)
			}

			rows := [][]string{{"SLUG", "NAME", "ROLE"}}
			for _, item := range items {
				var organization api.Organization
				if err := json.Unmarshal(item, &organization); err != nil {
					return fmt.Errorf("decode an organization: %w", err)
				}
				rows = append(rows, []string{organization.Slug, organization.Name, organization.Role})
			}

			return writeTable(streams.Out, rows)
		},
	}
	command.Flags().BoolVar(&asJSON, "json", false, "Print the organizations as a JSON array")

	return command
}

// writeJSONItems prints the API's objects as one array, without changing them.
func writeJSONItems(writer io.Writer, items []json.RawMessage) error {
	encoded, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(writer, "%s\n", encoded)

	return err
}

// writeTable aligns rows into columns. Cells come from the API and may hold
// names people chose, so control characters are removed before printing.
func writeTable(writer io.Writer, rows [][]string) error {
	table := tabwriter.NewWriter(writer, 0, 0, 2, ' ', 0)
	for _, row := range rows {
		cells := make([]string, len(row))
		for index, cell := range row {
			cells[index] = stripControl(cell)
		}
		if _, err := fmt.Fprintln(table, strings.Join(cells, "\t")); err != nil {
			return err
		}
	}

	return table.Flush()
}

func stripControl(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
}
