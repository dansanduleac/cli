//go:build !darwin || !cgo

package keyring

import (
	"errors"

	"github.com/zalando/go-keyring"
)

func backendSet(service, user, secret string) error {
	return keyring.Set(service, user, secret)
}

func backendGet(service, user string) (string, error) {
	val, err := keyring.Get(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return val, err
}

func backendDelete(service, user string) error {
	return keyring.Delete(service, user)
}
