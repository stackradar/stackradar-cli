package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/stackradar/stackradar-cli/internal/api"
)

func newMembersCommand(streams Streams, env environment) *cobra.Command {
	command := &cobra.Command{
		Use:   "members",
		Short: "Work with the members of an organization",
		Args:  cobra.NoArgs,
	}
	addAPIURLFlag(command)

	command.AddCommand(newMembersListCommand(streams, env))

	return command
}

func newMembersListCommand(streams Streams, env environment) *cobra.Command {
	var slug string
	var asJSON bool

	command := &cobra.Command{
		Use:   "list",
		Short: "List the members of an organization",
		Long: `List the members of an organization, with their role and whether they have
multi-factor authentication. Only the organization's Owners can list members.`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			slug = strings.TrimSpace(slug)
			if slug == "" {
				return errors.New("an organization is required; pass --org with its slug from `stackradar orgs list`")
			}

			access, err := env.apiAccess(command)
			if err != nil {
				return err
			}

			items, err := access.client.Members(command.Context(), slug)
			if err != nil {
				return membersError(access.signInError(err), slug)
			}
			if asJSON {
				return writeJSONItems(streams.Out, items)
			}

			rows := [][]string{{"NAME", "EMAIL", "ROLE", "MFA", "JOINED"}}
			for _, item := range items {
				var member api.Member
				if err := json.Unmarshal(item, &member); err != nil {
					return fmt.Errorf("decode a member: %w", err)
				}
				rows = append(rows, []string{member.Name, member.Email, member.Role, yesNo(member.MFAEnabled), joinedDate(member.JoinedAt)})
			}

			return writeTable(streams.Out, rows)
		},
	}
	command.Flags().StringVar(&slug, "org", "", "Organization `slug`, as stackradar orgs list shows it")
	command.Flags().BoolVar(&asJSON, "json", false, "Print the members as a JSON array")
	_ = command.MarkFlagRequired("org")

	return command
}

func membersError(err error, slug string) error {
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		return err
	}

	slug = stripControl(slug)
	switch apiErr.Status {
	case http.StatusNotFound:
		return fmt.Errorf("organization %s not found, or the API is not enabled for it", slug)
	case http.StatusForbidden:
		if apiErr.Message == "" {
			return fmt.Errorf("not allowed to list the members of %s; only Owners can", slug)
		}
		return fmt.Errorf("not allowed to list the members of %s; only Owners can: %s", slug, apiErr.Message)
	default:
		return err
	}
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}

	return "no"
}

func joinedDate(joinedAt *string) string {
	if joinedAt == nil || *joinedAt == "" {
		return "-"
	}
	if parsed, err := time.Parse(time.RFC3339, *joinedAt); err == nil {
		return parsed.UTC().Format(time.DateOnly)
	}

	return *joinedAt
}
