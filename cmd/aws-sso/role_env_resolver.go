package main

/*
 * AWS SSO CLI
 * Copyright (c) 2021-2023 Aaron Turner  <synfinatic at gmail dot com>
 *
 * This program is free software: you can redistribute it
 * and/or modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or with the authors permission any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

import (
	"os"

	"github.com/alecthomas/kong"
)

// roleEnvTag names the env var that fills a role-selecting flag
// (--arn, --account, --role) when it isn't given on the command line.
const roleEnvTag = "roleenv"

// roleEnvUnlessTag names an env var that, when set, stops roleEnvTag from
// filling the flag.  --account and --role use it so that $AWS_SSO_ROLE_ARN
// wins, as in SelectCliArgs.Update(), and the env never fills both --arn and
// --account/--role, which would trip their xor groups.
const roleEnvUnlessTag = "roleenvunless"

// roleSelectTag marks a flag that selects a role (--arn, --account, --role,
// --profile).  Giving any of them on the command line stops the env fill.
const roleSelectTag = "roleselect"

// roleEnvResolver fills --arn, or else --account and --role, from
// $AWS_SSO_ROLE_ARN, $AWS_SSO_ACCOUNT_ID and $AWS_SSO_ROLE_NAME, but only
// when no role-selecting flag was given on the command line.  `eval` exports
// all three vars, so with plain `env=` tags an inherited $AWS_SSO_ROLE_ARN
// would win over an explicit --account and --role.
func roleEnvResolver() kong.Resolver {
	return kong.ResolverFunc(func(kctx *kong.Context, _ *kong.Path, flag *kong.Flag) (any, error) {
		envName := flag.Tag.Get(roleEnvTag)
		if envName == "" || roleSelectedOnCommandLine(kctx) {
			return nil, nil
		}
		if unless := flag.Tag.Get(roleEnvUnlessTag); unless != "" && os.Getenv(unless) != "" {
			return nil, nil
		}
		if value := os.Getenv(envName); value != "" {
			return value, nil
		}
		return nil, nil
	})
}

func roleSelectedOnCommandLine(kctx *kong.Context) bool {
	for _, path := range kctx.Path {
		if path.Flag == nil || path.Resolved {
			continue
		}
		if path.Flag.Tag.Has(roleSelectTag) {
			return true
		}
	}
	return false
}
