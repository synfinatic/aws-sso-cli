//go:build e2etests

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
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/synfinatic/aws-sso-cli/internal/awsmock"
	"github.com/synfinatic/aws-sso-cli/internal/awsparse"
	sso "github.com/synfinatic/aws-sso-cli/internal/sso"
	ssoauth "github.com/synfinatic/aws-sso-cli/internal/sso/auth"
	"github.com/synfinatic/aws-sso-cli/internal/storage"
)

// These tests run the real aws-sso binary with real argv and environment, so
// they cover kong parsing, the roleenv resolver and SelectCliArgs together:
// the CLI experience that the struct-driven e2e tests skip.
//
// The binary can't be pointed at the mock AWS server, so the setup seeds the
// secure store and cache with unexpired credentials for two roles.  `exec`
// then runs fully offline, and its subshell prints which role it got.

const cliTestAccount = int64(123456789012)

var (
	cliReadOnlyArn  = awsparse.MakeRoleARN(cliTestAccount, "ReadOnly")
	cliPowerUserArn = awsparse.MakeRoleARN(cliTestAccount, "PowerUser")
)

// cliRoleKey is the AWS_ACCESS_KEY_ID seeded for a role, so the subshell
// output proves which credentials were used, not only which ARN was chosen.
func cliRoleKey(role string) string {
	return "AKID" + strings.ToUpper(role)
}

// cliSetup is a built binary plus an isolated $HOME holding a config, a
// cache and a secure store with valid SSO and role credentials.
type cliSetup struct {
	bin    string
	home   string
	config string
}

func newCLISetup(t *testing.T) *cliSetup {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "aws-sso-e2e")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	require.NoError(t, err, "go build: %s", out)

	// The binary reads its cache from $HOME/.config/aws-sso/cache.json.
	home := t.TempDir()
	cacheDir := filepath.Join(home, ".config", "aws-sso")
	require.NoError(t, os.MkdirAll(cacheDir, 0700))

	server := awsmock.NewMockAWSServer()
	t.Cleanup(server.Close)

	configPath := writeTestConfig(t, home, server.URL(), "Default", nil, "device_code", "")
	settings, err := sso.LoadSettings(configPath, filepath.Join(cacheDir, "cache.json"),
		DEFAULT_CONFIG, sso.OverrideSettings{})
	require.NoError(t, err)

	store, err := storage.OpenJsonStore(context.Background(), filepath.Join(home, "store.json"))
	require.NoError(t, err)

	ssoConf, err := settings.GetSelectedSSO("Default")
	require.NoError(t, err)
	ssoName, err := settings.GetSelectedSSOName("Default")
	require.NoError(t, err)

	origAwsSSO := AwsSSO
	AwsSSO = ssoauth.NewAWSSSOForTest(ssoConf, store, server.URL())
	t.Cleanup(func() { AwsSSO = origAwsSSO })

	setup := &e2eSetup{
		Server:   server,
		Settings: settings,
		Store:    store,
		SSOConf:  ssoConf,
		SSOName:  ssoName,
		TempDir:  home,
	}
	preAuth(t, setup)
	populateCache(t, setup) // ReadOnly and PowerUser in account 123456789012

	expires := time.Now().Add(1 * time.Hour)
	for _, role := range []string{"ReadOnly", "PowerUser"} {
		arn := awsparse.MakeRoleARN(cliTestAccount, role)
		require.NoError(t, store.SaveRoleCredentials(context.Background(), arn, storage.RoleCredentials{
			RoleName:        role,
			AccountId:       cliTestAccount,
			AccessKeyId:     cliRoleKey(role),
			SecretAccessKey: "SECRET" + role,
			SessionToken:    "TOKEN" + role,
			Expiration:      expires.UnixMilli(),
		}))
		require.NoError(t, settings.Cache.SetRoleExpires(arn, expires.Unix()))
	}
	require.NoError(t, settings.Cache.Save(false))

	return &cliSetup{bin: bin, home: home, config: configPath}
}

// run runs the binary with args.  Every inherited AWS_* var is dropped so the
// host's environment can't leak in; env adds the vars the test wants.
func (c *cliSetup) run(t *testing.T, env map[string]string, args ...string) (string, string, int) {
	t.Helper()

	subEnv := []string{}
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		if k == "HOME" || k == "XDG_CONFIG_HOME" || strings.HasPrefix(k, "AWS_") {
			continue
		}
		subEnv = append(subEnv, kv)
	}
	subEnv = append(subEnv, "HOME="+c.home)
	for k, v := range env {
		subEnv = append(subEnv, k+"="+v)
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.Command(c.bin, append([]string{"--config", c.config}, args...)...) // nolint:gosec
	cmd.Env = subEnv
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	code := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr), "running binary: %v", err)
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

// evalEnv is the environment `eval $(aws-sso eval ...)` leaves behind for
// the ReadOnly role.
func evalEnv() map[string]string {
	return map[string]string{
		"AWS_ACCESS_KEY_ID":     cliRoleKey("ReadOnly"),
		"AWS_SECRET_ACCESS_KEY": "SECRETReadOnly",
		"AWS_SESSION_TOKEN":     "TOKENReadOnly",
		"AWS_SSO_ROLE_ARN":      cliReadOnlyArn,
		"AWS_SSO_ACCOUNT_ID":    "123456789012",
		"AWS_SSO_ROLE_NAME":     "ReadOnly",
	}
}

// execReport is the subshell command that prints the role exec selected.
var execReport = []string{"/bin/sh", "-c", "echo ARN=$AWS_SSO_ROLE_ARN KEY=$AWS_ACCESS_KEY_ID"}

// TestE2ECLIExecRoleSelection checks which role `aws-sso exec` assumes for
// each mix of role flags and inherited env vars.
func TestE2ECLIExecRoleSelection(t *testing.T) {
	c := newCLISetup(t)

	onlyAccountRole := map[string]string{
		"AWS_SSO_ACCOUNT_ID": "123456789012",
		"AWS_SSO_ROLE_NAME":  "PowerUser",
	}
	mismatched := map[string]string{
		"AWS_SSO_ROLE_ARN":   cliPowerUserArn,
		"AWS_SSO_ACCOUNT_ID": "123456789012",
		"AWS_SSO_ROLE_NAME":  "ReadOnly",
	}

	tests := []struct {
		name string
		env  map[string]string
		args []string
		role string
	}{
		{"account and role flags", nil,
			[]string{"--account", "123456789012", "--role", "PowerUser"}, "PowerUser"},
		{"arn flag", nil,
			[]string{"--arn", cliPowerUserArn}, "PowerUser"},
		{"profile flag", nil,
			[]string{"--profile", "123456789012:PowerUser"}, "PowerUser"},
		// #1525: an inherited $AWS_SSO_ROLE_ARN must not beat explicit flags.
		{"account and role flags after eval", evalEnv(),
			[]string{"-O", "--account", "123456789012", "--role", "PowerUser"}, "PowerUser"},
		{"arn flag after eval", evalEnv(),
			[]string{"-O", "--arn", cliPowerUserArn}, "PowerUser"},
		{"profile flag after eval", evalEnv(),
			[]string{"-O", "--profile", "123456789012:PowerUser"}, "PowerUser"},
		{"no flags after eval uses env arn", evalEnv(),
			[]string{"-O"}, "ReadOnly"},
		{"no flags with only env account and role", onlyAccountRole,
			nil, "PowerUser"},
		// #1531: the env fills only --arn when it is set, so this isn't an xor error.
		{"no flags with mismatched env prefers arn", mismatched,
			nil, "PowerUser"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append(append([]string{"exec"}, tt.args...), execReport...)
			stdout, stderr, code := c.run(t, tt.env, args...)
			require.Equal(t, 0, code, "stderr: %s", stderr)
			arn := awsparse.MakeRoleARN(cliTestAccount, tt.role)
			assert.Contains(t, stdout, "ARN="+arn+" KEY="+cliRoleKey(tt.role))
		})
	}
}

// TestE2ECLIConflictingRoleFlags checks that every command taking role flags
// rejects contradictory ones before doing anything, instead of silently
// ignoring some of them (#1531).
func TestE2ECLIConflictingRoleFlags(t *testing.T) {
	c := newCLISetup(t)

	commands := map[string][]string{
		"console":  {"console"},
		"exec":     {"exec"},
		"ecs load": {"ecs", "load"},
	}
	conflicts := []struct {
		name string
		args []string
		err  string
	}{
		{"arn with account and role",
			[]string{"--arn", cliPowerUserArn, "--account", "123456789012", "--role", "ReadOnly"},
			"--arn and --account can't be used together"},
		{"arn with role",
			[]string{"--arn", cliPowerUserArn, "--role", "ReadOnly"},
			"--arn and --role can't be used together"},
		{"short arn with short account",
			[]string{"-a", cliPowerUserArn, "-A", "123456789012"},
			"--arn and --account can't be used together"},
		{"profile with arn",
			[]string{"--profile", "123456789012:PowerUser", "--arn", cliPowerUserArn},
			"--arn and --profile can't be used together"},
		{"profile with account and role",
			[]string{"--profile", "123456789012:PowerUser", "--account", "123456789012", "--role", "ReadOnly"},
			"--account and --profile can't be used together"},
	}

	for name, cmd := range commands {
		for _, tt := range conflicts {
			t.Run(name+" "+tt.name, func(t *testing.T) {
				args := append(append([]string{}, cmd...), tt.args...)
				if name == "exec" {
					args = append(args, "/bin/sh", "-c", "echo RAN")
				}
				// The eval env must not change the verdict on typed flags.
				stdout, stderr, code := c.run(t, evalEnv(), args...)
				assert.NotEqual(t, 0, code, "conflicting flags must fail")
				assert.Contains(t, stderr, tt.err)
				assert.NotContains(t, stdout, "RAN", "exec must not run the command")
			})
		}
	}
}
