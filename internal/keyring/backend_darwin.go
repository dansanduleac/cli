//go:build darwin && cgo

package keyring

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	gokeychain "github.com/99designs/go-keychain"
)

const (
	encodingPrefix       = "go-keyring-encoded:"
	base64EncodingPrefix = "go-keyring-base64:"
)

func queryItem(service, user string) gokeychain.Item {
	item := gokeychain.NewItem()
	item.SetSecClass(gokeychain.SecClassGenericPassword)
	item.SetService(service)
	item.SetAccount(user)
	item.SetMatchLimit(gokeychain.MatchLimitOne)
	return item
}

func backendSet(service, user, secret string) error {
	item := queryItem(service, user)
	item.SetLabel(service)
	item.SetDescription("GitHub CLI authentication token")
	item.SetData([]byte(encodeSecret(secret)))
	item.SetAccess(&gokeychain.Access{
		Label: service,
	})

	err := gokeychain.AddItem(item)
	if errors.Is(err, gokeychain.ErrorDuplicateItem) {
		update := gokeychain.NewItem()
		update.SetLabel(service)
		update.SetDescription("GitHub CLI authentication token")
		update.SetData([]byte(encodeSecret(secret)))
		return gokeychain.UpdateItem(queryItem(service, user), update)
	}
	return err
}

func backendGet(service, user string) (string, error) {
	item := queryItem(service, user)
	item.SetReturnData(true)

	results, err := gokeychain.QueryItem(item)
	if errors.Is(err, gokeychain.ErrorItemNotFound) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if len(results) == 0 {
		return "", ErrNotFound
	}
	return decodeSecret(string(results[0].Data))
}

func backendDelete(service, user string) error {
	err := gokeychain.DeleteItem(queryItem(service, user))
	if errors.Is(err, gokeychain.ErrorItemNotFound) {
		return ErrNotFound
	}
	return err
}

func encodeSecret(secret string) string {
	return base64EncodingPrefix + base64.StdEncoding.EncodeToString([]byte(secret))
}

func decodeSecret(secret string) (string, error) {
	secret = strings.TrimSpace(secret)
	if strings.HasPrefix(secret, encodingPrefix) {
		decoded, err := hex.DecodeString(secret[len(encodingPrefix):])
		return string(decoded), err
	}
	if strings.HasPrefix(secret, base64EncodingPrefix) {
		decoded, err := base64.StdEncoding.DecodeString(secret[len(base64EncodingPrefix):])
		return string(decoded), err
	}
	return secret, nil
}
