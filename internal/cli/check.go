package cli

import (
	"github.com/spf13/cobra"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

func newCheckCmd(env Env, o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "check <npm|pypi> <package>[@version]",
		Short: "Score a single package",
		Example: `  pkgtrust check npm express
  pkgtrust check npm @types/node@20.11.0
  pkgtrust check pypi requests==2.31.0`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			eco, err := pkg.ParseEcosystem(args[0])
			if err != nil {
				return err
			}
			ref, err := pkg.ParseRef(eco, args[1])
			if err != nil {
				return err
			}
			return o.run(cmd.Context(), env, []pkg.Dependency{{Ref: ref}})
		},
	}
}
