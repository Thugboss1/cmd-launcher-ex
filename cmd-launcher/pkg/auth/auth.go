package auth

import (
	"fmt"

	"github.com/telecter/cmd-launcher/pkg/exauth"
)

type Session struct {
	UUID        string
	Username    string
	AccessToken string
}

func Authenticate() (Session, error) {
	acc := exauth.NewExcAccount("DjBetonomeshalka", "Lesorub228")
	if err := acc.Auth(); err != nil {
		return Session{}, fmt.Errorf("exauth: %w", err)
	}
	return Session{
		Username:    acc.Username,
		UUID:        acc.UUID,
		AccessToken: acc.Token,
	}, nil
}
