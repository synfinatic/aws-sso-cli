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

	t.Run("env fills all three when no role flag is given", func(t *testing.T) {
		setEvalRoleEnv(t)
		cli := parseTestArgs("console")
		assert.Equal(t, "arn:aws:iam::111111111111:role/EnvRole", cli.Console.Arn)
		assert.Equal(t, AccountID(111111111111), cli.Console.AccountId)
		assert.Equal(t, "EnvRole", cli.Console.Role)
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
