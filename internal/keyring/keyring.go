// Package keyring is a simple wrapper that adds timeouts to platform keyring backends.
package keyring

import (
	"errors"
	"sync"
	"time"
)

var ErrNotFound = errors.New("secret not found in keyring")

var mockState = struct {
	sync.Mutex
	enabled bool
	err     error
	values  map[string]map[string]string
}{}

type TimeoutError struct {
	message string
}

func (e *TimeoutError) Error() string {
	return e.message
}

// Set secret in keyring for user.
func Set(service, user, secret string) error {
	ch := make(chan error, 1)
	go func() {
		defer close(ch)
		ch <- set(service, user, secret)
	}()
	select {
	case err := <-ch:
		return err
	case <-time.After(3 * time.Second):
		return &TimeoutError{"timeout while trying to set secret in keyring"}
	}
}

// Get secret from keyring given service and user name.
func Get(service, user string) (string, error) {
	ch := make(chan struct {
		val string
		err error
	}, 1)
	go func() {
		defer close(ch)
		val, err := get(service, user)
		ch <- struct {
			val string
			err error
		}{val, err}
	}()
	select {
	case res := <-ch:
		return res.val, res.err
	case <-time.After(3 * time.Second):
		return "", &TimeoutError{"timeout while trying to get secret from keyring"}
	}
}

// Delete secret from keyring.
func Delete(service, user string) error {
	ch := make(chan error, 1)
	go func() {
		defer close(ch)
		ch <- deleteSecret(service, user)
	}()
	select {
	case err := <-ch:
		return err
	case <-time.After(3 * time.Second):
		return &TimeoutError{"timeout while trying to delete secret from keyring"}
	}
}

func MockInit() {
	mockState.Lock()
	defer mockState.Unlock()
	mockState.enabled = true
	mockState.err = nil
	mockState.values = map[string]map[string]string{}
}

func MockInitWithError(err error) {
	mockState.Lock()
	defer mockState.Unlock()
	mockState.enabled = true
	mockState.err = err
	mockState.values = map[string]map[string]string{}
}

func set(service, user, secret string) error {
	if ok, err := mockSet(service, user, secret); ok {
		return err
	}
	return backendSet(service, user, secret)
}

func get(service, user string) (string, error) {
	if ok, val, err := mockGet(service, user); ok {
		return val, err
	}
	return backendGet(service, user)
}

func deleteSecret(service, user string) error {
	if ok, err := mockDelete(service, user); ok {
		return err
	}
	return backendDelete(service, user)
}

func mockSet(service, user, secret string) (bool, error) {
	mockState.Lock()
	defer mockState.Unlock()
	if !mockState.enabled {
		return false, nil
	}
	if mockState.err != nil {
		return true, mockState.err
	}
	if mockState.values[service] == nil {
		mockState.values[service] = map[string]string{}
	}
	mockState.values[service][user] = secret
	return true, nil
}

func mockGet(service, user string) (bool, string, error) {
	mockState.Lock()
	defer mockState.Unlock()
	if !mockState.enabled {
		return false, "", nil
	}
	if mockState.err != nil {
		return true, "", mockState.err
	}
	users := mockState.values[service]
	if users == nil {
		return true, "", ErrNotFound
	}
	secret, ok := users[user]
	if !ok {
		return true, "", ErrNotFound
	}
	return true, secret, nil
}

func mockDelete(service, user string) (bool, error) {
	mockState.Lock()
	defer mockState.Unlock()
	if !mockState.enabled {
		return false, nil
	}
	if mockState.err != nil {
		return true, mockState.err
	}
	if users := mockState.values[service]; users != nil {
		delete(users, user)
	}
	return true, nil
}
