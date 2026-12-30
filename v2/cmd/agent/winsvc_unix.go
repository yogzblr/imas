//go:build !windows

package main

import "context"

// runAsWindowsService reports false: only Windows has a service dispatcher.
func runAsWindowsService(string, func(context.Context) error) (bool, error) { return false, nil }
