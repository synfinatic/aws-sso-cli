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

// Embed one of these types in a command struct to declare its auth level.  Kong
// calls the promoted AfterApply hook when the command is selected.  Commands
// whose auth level depends on their flags define their own AfterApply instead.
//
// This requires kong v1.17.0 or later: older versions silently skip hooks
// promoted from unexported embedded types.

// authRequired loads the config and requires a valid SSO login.
type authRequired struct{}

func (authRequired) AfterApply(runCtx *RunContext) error {
	runCtx.Auth = AUTH_REQUIRED
	return nil
}

// authSkip loads the config but does not require an SSO login.
type authSkip struct{}

func (authSkip) AfterApply(runCtx *RunContext) error {
	runCtx.Auth = AUTH_SKIP
	return nil
}

// authNoConfig runs the command without loading the config.
type authNoConfig struct{}

func (authNoConfig) AfterApply(runCtx *RunContext) error {
	runCtx.Auth = AUTH_NO_CONFIG
	return nil
}
