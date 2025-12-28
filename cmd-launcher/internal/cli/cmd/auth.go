package cmd

import (
	"github.com/alecthomas/kong"
)

type AuthCmd struct{}

func (c *AuthCmd) Run(ctx *kong.Context) error {
	return nil
}
