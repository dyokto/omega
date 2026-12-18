package cli

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func newJoinTokenCommand() *cobra.Command {
	pc := &policyClient{}
	cmd := &cobra.Command{
		Use:   "join-token",
		Short: "Create single-use join tokens that agents redeem for their own SVID",
	}
	cmd.PersistentFlags().StringVar(&pc.server, "server", "http://127.0.0.1:8080", "control plane HTTP base URL")
	cmd.PersistentFlags().StringVar(&pc.serverCA, "server-ca", "", "CA bundle (PEM) that verifies the control plane's certificate")
	cmd.PersistentFlags().StringVar(&pc.cert, "client-cert", "", "client certificate (PEM) with a SPIFFE ID, presented over mTLS; under --require-auth only a --domain-root-admin may create tokens")
	cmd.PersistentFlags().StringVar(&pc.key, "client-key", "", "private key (PEM) of --client-cert")

	var (
		spiffeID string
		ttl      time.Duration
	)
	create := &cobra.Command{
		Use:   "create --spiffe-id <id>",
		Short: "Create a join token for one SPIFFE ID",
		Long: `Create a join token for one SPIFFE ID. An agent started with
--join-token redeems it once for an SVID with that ID. The token is
printed once; the server keeps only its SHA-256.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if spiffeID == "" {
				return errors.New("--spiffe-id is required")
			}
			if ttl < time.Second || ttl%time.Second != 0 {
				return errors.New("--ttl must be a whole number of seconds, at least 1s")
			}
			body := map[string]any{"spiffe_id": spiffeID, "ttl_seconds": int(ttl / time.Second)}
			resp, out, err := pc.do(http.MethodPost, strings.TrimRight(pc.server, "/")+"/v1/join-tokens", body, nil)
			if err != nil {
				return err
			}
			return printBody(c.OutOrStdout(), resp, out)
		},
	}
	create.Flags().StringVar(&spiffeID, "spiffe-id", "", "the SPIFFE ID the agent that redeems the token gets, e.g. spiffe://omega.local/nodes/n1")
	create.Flags().DurationVar(&ttl, "ttl", 10*time.Minute, "how long the token can be redeemed (at most 24h)")
	cmd.AddCommand(create)
	return cmd
}
