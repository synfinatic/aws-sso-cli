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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setEvalRoleEnv(t *testing.T) {
	t.Setenv("AWS_SSO_ROLE_ARN", "arn:aws:iam::111111111111:role/EnvRole")
	t.Setenv("AWS_SSO_ACCOUNT_ID", "111111111111")
	t.Setenv("AWS_SSO_ROLE_NAME", "EnvRole")
}

func parseTestArgs(args ...string) *CLI {
	ctx := &RunContext{Cli: &CLI{}, Auth: AUTH_UNKNOWN}
	parseArgsFrom(ctx, args)
	return ctx.Cli
}

func TestRoleEnvResolver(t *testing.T) {
	t.Run("explicit account and role win over env from eval", func(t *testing.T) {
		setEvalRoleEnv(t)
		cli := parseTestArgs("console", "--account", "222222222222", "--role", "FlagRole")
		assert.Equal(t, "", cli.Console.Arn)
		assert.Equal(t, AccountID(222222222222), cli.Console.AccountId)
		assert.Equal(t, "FlagRole", cli.Console.Role)
	})

	t.Run("explicit arn ignores env account and role", func(t *testing.T) {
		setEvalRoleEnv(t)
		cli := parseTestArgs("console", "--arn", "arn:aws:iam::333333333333:role/ArnRole")
		assert.Equal(t, "arn:aws:iam::333333333333:role/ArnRole", cli.Console.Arn)
		assert.Equal(t, AccountID(0), cli.Console.AccountId)
		assert.Equal(t, "", cli.Console.Role)
	})

	t.Run("env fills only arn when all three are set", func(t *testing.T) {
		setEvalRoleEnv(t)
		cli := parseTestArgs("console")
		assert.Equal(t, "arn:aws:iam::111111111111:role/EnvRole", cli.Console.Arn)
		assert.Equal(t, AccountID(0), cli.Console.AccountId)
		assert.Equal(t, "", cli.Console.Role)
	})

	t.Run("profile on ecs load is not mixed with env account and role", func(t *testing.T) {
		setEvalRoleEnv(t)
		cli := parseTestArgs("ecs", "load", "--profile", "MyProfile")
		assert.Equal(t, "MyProfile", cli.Ecs.Load.Profile)
		assert.Equal(t, AccountID(0), cli.Ecs.Load.AccountId)
		assert.Equal(t, "", cli.Ecs.Load.Role)
	})

	t.Run("flags without the env tag are not filled", func(t *testing.T) {
		setEvalRoleEnv(t)
		cli := parseTestArgs("tags")
		assert.Equal(t, AccountID(0), cli.Tags.AccountId)
		assert.Equal(t, "", cli.Tags.Role)
	})
}

// parseTestArgsErr parses args and returns kong's error instead of exiting.
func parseTestArgsErr(args ...string) (*CLI, error) {
	ctx := &RunContext{Cli: &CLI{}, Auth: AUTH_UNKNOWN}
	_, err := newParser(ctx).Parse(args)
	return ctx.Cli, err
}

type roleArgs struct {
	Arn       string
	AccountId AccountID
	Role      string
}

func TestRoleSelectFlagsMutuallyExclusive(t *testing.T) {
	const arn = "arn:aws:iam::333333333333:role/ArnRole"
	commands := []struct {
		name string
		cmd  []string
		get  func(*CLI) roleArgs
	}{
		{"console", []string{"console"}, func(c *CLI) roleArgs {
			return roleArgs{c.Console.Arn, c.Console.AccountId, c.Console.Role}
		}},
		{"exec", []string{"exec"}, func(c *CLI) roleArgs {
			return roleArgs{c.Exec.Arn, c.Exec.AccountId, c.Exec.Role}
		}},
		{"ecs load", []string{"ecs", "load"}, func(c *CLI) roleArgs {
			return roleArgs{c.Ecs.Load.Arn, c.Ecs.Load.AccountId, c.Ecs.Load.Role}
		}},
	}

	conflicts := []struct {
		name string
		args []string
		err  string
	}{
		{"arn account role", []string{"--arn", arn, "--account", "222222222222", "--role", "R"}, "--arn and --account can't be used together"},
		{"arn role", []string{"--arn", arn, "--role", "R"}, "--arn and --role can't be used together"},
		{"profile arn", []string{"--profile", "P", "--arn", arn}, "can't be used together"},
		{"profile account", []string{"--profile", "P", "--account", "222222222222"}, "can't be used together"},
	}

	for _, c := range commands {
		for _, tt := range conflicts {
			t.Run(c.name+" rejects "+tt.name, func(t *testing.T) {
				_, err := parseTestArgsErr(append(c.cmd, tt.args...)...)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.err)
			})
		}

		t.Run(c.name+" accepts account and role", func(t *testing.T) {
			cli, err := parseTestArgsErr(append(c.cmd, "--account", "222222222222", "--role", "R")...)
			require.NoError(t, err)
			assert.Equal(t, roleArgs{"", 222222222222, "R"}, c.get(cli))
		})

		t.Run(c.name+" env with all three vars selects arn", func(t *testing.T) {
			setEvalRoleEnv(t)
			cli, err := parseTestArgsErr(c.cmd...)
			require.NoError(t, err)
			assert.Equal(t, roleArgs{"arn:aws:iam::111111111111:role/EnvRole", 0, ""}, c.get(cli))
		})

		t.Run(c.name+" env without arn selects account and role", func(t *testing.T) {
			t.Setenv("AWS_SSO_ROLE_ARN", "")
			t.Setenv("AWS_SSO_ACCOUNT_ID", "111111111111")
			t.Setenv("AWS_SSO_ROLE_NAME", "EnvRole")
			cli, err := parseTestArgsErr(c.cmd...)
			require.NoError(t, err)
			assert.Equal(t, roleArgs{"", 111111111111, "EnvRole"}, c.get(cli))
		})
	}
}
