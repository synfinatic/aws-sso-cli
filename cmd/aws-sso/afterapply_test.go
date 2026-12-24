package main

/*
 * AWS SSO CLI
 * Copyright (c) 2021-2026 Aaron Turner  <synfinatic at gmail dot com>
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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAfterApply(t *testing.T) {
	cases := []struct {
		name     string
		apply    func(*RunContext) error
		wantAuth CommandAuth
	}{
		{"CacheCmd", CacheCmd{}.AfterApply, AUTH_REQUIRED},
		{"CompleteCmd", CompleteCmd{}.AfterApply, AUTH_NO_CONFIG},
		{"ConsoleCmd", ConsoleCmd{}.AfterApply, AUTH_REQUIRED},
		{"CredentialsCmd", CredentialsCmd{}.AfterApply, AUTH_REQUIRED},
		{"DefaultCmd", DefaultCmd{}.AfterApply, AUTH_SKIP},
		{"EcsAuthCmd", EcsAuthCmd{}.AfterApply, AUTH_SKIP},
		{"EcsListCmd", EcsListCmd{}.AfterApply, AUTH_SKIP},
		{"EcsLoadCmd", EcsLoadCmd{}.AfterApply, AUTH_REQUIRED},
		{"EcsProfileCmd", EcsProfileCmd{}.AfterApply, AUTH_SKIP},
		{"EcsSSLCmd", EcsSSLCmd{}.AfterApply, AUTH_SKIP},
		{"EcsUnloadCmd", EcsUnloadCmd{}.AfterApply, AUTH_NO_CONFIG},
		{"ExecCmd", ExecCmd{}.AfterApply, AUTH_REQUIRED},
		{"ListCmd", ListCmd{}.AfterApply, AUTH_SKIP},
		{"ListSSORolesCmd", ListSSORolesCmd{}.AfterApply, AUTH_SKIP},
		{"LoginCmd", LoginCmd{}.AfterApply, AUTH_SKIP},
		{"LogoutCmd", LogoutCmd{}.AfterApply, AUTH_SKIP},
		{"ProcessCmd", ProcessCmd{}.AfterApply, AUTH_REQUIRED},
		{"SetupProfilesCmd", SetupProfilesCmd{}.AfterApply, AUTH_REQUIRED},
		{"SetupWizardCmd", SetupWizardCmd{}.AfterApply, AUTH_SKIP},
		{"TagsCmd", TagsCmd{}.AfterApply, AUTH_SKIP},
		{"TimeCmd", TimeCmd{}.AfterApply, AUTH_SKIP},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rctx := &RunContext{}
			require.NoError(t, tc.apply(rctx))
			assert.Equal(t, tc.wantAuth, rctx.Auth)
		})
	}
}

// TestParsedCommandAuth parses each command with kong, rather than calling
// AfterApply directly, to prove that kong really runs the hook.  Hooks promoted
// from the embedded auth types are silently skipped by kong before v1.17.0.
func TestParsedCommandAuth(t *testing.T) {
	cases := []struct {
		args     string
		wantAuth CommandAuth
	}{
		{"", AUTH_SKIP}, // DefaultCmd
		{"cache", AUTH_REQUIRED},
		{"console", AUTH_REQUIRED},
		{"credentials --profile foo", AUTH_REQUIRED},
		{"ecs docker start", AUTH_SKIP},
		{"ecs docker start --default foo", AUTH_REQUIRED},
		{"ecs docker stop", AUTH_NO_CONFIG},
		{"ecs docker write-secrets", AUTH_SKIP},
		{"ecs list", AUTH_SKIP},
		{"ecs load", AUTH_REQUIRED},
		{"ecs profile", AUTH_SKIP},
		{"ecs server", AUTH_SKIP},
		{"ecs server --default foo", AUTH_REQUIRED},
		{"ecs server --docker", AUTH_NO_CONFIG},
		{"ecs unload", AUTH_NO_CONFIG},
		{"eval", AUTH_REQUIRED},
		{"eval --clear", AUTH_SKIP},
		{"exec", AUTH_REQUIRED},
		{"list", AUTH_SKIP},
		{"list-sso-roles", AUTH_SKIP},
		{"login", AUTH_SKIP},
		{"logout", AUTH_SKIP},
		{"process", AUTH_REQUIRED},
		{"setup completions", AUTH_NO_CONFIG},
		{"setup ecs auth", AUTH_SKIP},
		{"setup ecs ssl", AUTH_SKIP},
		{"setup profiles", AUTH_REQUIRED},
		{"setup wizard", AUTH_SKIP},
		{"tags", AUTH_SKIP},
		{"time", AUTH_SKIP},
	}

	// version exits from its BeforeReset hook, so it never sets Auth
	tested := map[string]bool{"version": true}
	for _, tc := range cases {
		t.Run("aws-sso "+tc.args, func(t *testing.T) {
			require.NotEqual(t, AUTH_UNKNOWN, tc.wantAuth, "command must declare an auth level")
			ctx := &RunContext{Cli: &CLI{}, Auth: AUTH_UNKNOWN}
			kctx, err := newParser(ctx).Parse(strings.Fields(tc.args))
			require.NoError(t, err)
			assert.Equal(t, tc.wantAuth, ctx.Auth)
			tested[kctx.Selected().Path()] = true
		})
	}

	for _, leaf := range newParser(&RunContext{Cli: &CLI{}}).Model.Leaves(false) {
		assert.True(t, tested[leaf.Path()], "no auth test for command: %s", leaf.Path())
	}
}
