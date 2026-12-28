//go:build !linux

package gpo

import "os"

func reporterACL(_, _ string, _ os.FileMode) error { return nil }

func modeSansACL(_ string, mode os.FileMode) os.FileMode { return mode }
