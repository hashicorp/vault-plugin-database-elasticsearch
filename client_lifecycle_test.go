// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package elasticsearch

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dbplugin "github.com/hashicorp/vault/sdk/database/dbplugin/v5"
	"github.com/stretchr/testify/require"
)

type trackedConnections struct {
	server *httptest.Server
	active atomic.Int64
	opened atomic.Int64
}

func newConnectionTrackingServer(t *testing.T, useTLS bool, handler http.HandlerFunc) *trackedConnections {
	t.Helper()
	tracked := &trackedConnections{}
	tracked.server = httptest.NewUnstartedServer(handler)
	tracked.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			tracked.active.Add(1)
			tracked.opened.Add(1)
		case http.StateClosed, http.StateHijacked:
			tracked.active.Add(-1)
		}
	}
	if useTLS {
		tracked.server.StartTLS()
	} else {
		tracked.server.Start()
	}
	t.Cleanup(tracked.server.Close)
	return tracked
}

// TestElasticsearch_ClientLifecycle verifies that HTTP and TLS operations share a
// connection pool and that shutdown releases it instead of abandoning connections.
func TestElasticsearch_ClientLifecycle(t *testing.T) {
	t.Parallel()
	for name, useTLS := range map[string]bool{"http": false, "https": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int64
			tracked := newConnectionTrackingServer(t, useTLS, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if _, err := w.Write([]byte("{}")); err != nil {
					t.Error(err)
				}
			})
			var plugin Elasticsearch
			t.Cleanup(func() { require.NoError(t, plugin.Close()) })
			config := map[string]interface{}{
				"url": tracked.server.URL, "username": "root", "password": "root-password",
			}
			if useTLS {
				config["insecure"] = true
			}
			_, err := plugin.Initialize(context.Background(), dbplugin.InitializeRequest{
				Config: config, VerifyConnection: true,
			})
			require.NoError(t, err)

			const cycles = 10
			for range cycles {
				created, err := plugin.NewUser(context.Background(), dbplugin.NewUserRequest{
					Password: "user-password",
					Statements: dbplugin.Statements{Commands: []string{
						"{\"elasticsearch_role_definition\":{\"cluster\":[\"monitor\"]}}",
					}},
				})
				require.NoError(t, err)
				_, err = plugin.UpdateUser(context.Background(), dbplugin.UpdateUserRequest{
					Username: created.Username,
					Password: &dbplugin.ChangePassword{NewPassword: "rotated-password"},
				})
				require.NoError(t, err)
				_, err = plugin.DeleteUser(context.Background(), dbplugin.DeleteUserRequest{Username: created.Username})
				require.NoError(t, err)
			}

			require.Equal(t, int64(1+5*cycles), requests.Load(), "exercise every HTTP call in the plugin operations")
			require.Equal(t, int64(1), tracked.opened.Load(), "reuse connections within and across operations")
			require.NoError(t, plugin.Close())
			require.Eventually(t, func() bool { return tracked.active.Load() == 0 },
				5*time.Second, time.Millisecond, "shutdown must release the pool")
			require.NoError(t, plugin.Close(), "repeated shutdown is safe")
			_, err = plugin.DeleteUser(context.Background(), dbplugin.DeleteUserRequest{Username: "user"})
			require.ErrorIs(
				t,
				err,
				errNotInitialized,
				"shutdown must prevent the old client from reopening connections",
			)
		})
	}
}

// TestElasticsearch_Reinitialize verifies that configuration replacement releases
// the previous pool and uses the new endpoint, TLS settings, credentials, and API path.
func TestElasticsearch_Reinitialize(t *testing.T) {
	t.Parallel()
	old := newConnectionTrackingServer(t, false, func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	})
	replacement := newConnectionTrackingServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "new-root" || password != "new-password" ||
			!strings.HasPrefix(r.URL.Path, "/_xpack/security/") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: replacement.server.Certificate().Raw})
	require.NoError(t, os.WriteFile(caFile, certificate, 0o600))

	var plugin Elasticsearch
	t.Cleanup(func() { require.NoError(t, plugin.Close()) })
	_, err := plugin.Initialize(context.Background(), dbplugin.InitializeRequest{
		Config: map[string]interface{}{
			"url":      old.server.URL,
			"username": "old-root",
			"password": "old-password",
		},
		VerifyConnection: true,
	})
	require.NoError(t, err)
	config := map[string]interface{}{
		"url": replacement.server.URL, "username": "new-root", "password": "new-password",
		"ca_cert": caFile, "use_old_xpack": true,
	}
	response, err := plugin.Initialize(context.Background(), dbplugin.InitializeRequest{
		Config: config, VerifyConnection: true,
	})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return old.active.Load() == 0 },
		5*time.Second, time.Millisecond, "replacement must release the old pool")

	config["password"] = "changed-input"
	response.Config["password"] = "changed-response"
	_, err = plugin.DeleteUser(context.Background(), dbplugin.DeleteUserRequest{Username: "user"})
	require.NoError(t, err, "caller-owned maps must not mutate the active configuration")
	require.Contains(t, plugin.SecretValues(), "new-password")
	require.NotContains(t, plugin.SecretValues(), "old-password")
	require.Equal(t, int64(1), replacement.opened.Load(), "reuse the verified replacement client")
	require.NoError(t, plugin.Close())
	require.Eventually(t, func() bool { return replacement.active.Load() == 0 },
		5*time.Second, time.Millisecond)
}

// TestElasticsearch_InitializeFailure verifies that failed verification releases
// the candidate pool without replacing a working client or its credentials.
func TestElasticsearch_InitializeFailure(t *testing.T) {
	t.Parallel()
	for name, status := range map[string]int{"authentication error": http.StatusUnauthorized, "invalid response": http.StatusOK} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			good := newConnectionTrackingServer(t, true, func(w http.ResponseWriter, r *http.Request) {
				if _, err := w.Write([]byte("{}")); err != nil {
					t.Error(err)
				}
			})
			bad := newConnectionTrackingServer(t, true, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				if _, err := w.Write([]byte("invalid JSON")); err != nil {
					t.Error(err)
				}
			})
			var plugin Elasticsearch
			t.Cleanup(func() { require.NoError(t, plugin.Close()) })
			_, err := plugin.Initialize(context.Background(), dbplugin.InitializeRequest{
				Config: map[string]interface{}{
					"url": good.server.URL, "username": "root", "password": "working-password", "insecure": true,
				},
				VerifyConnection: true,
			})
			require.NoError(t, err)
			_, err = plugin.Initialize(context.Background(), dbplugin.InitializeRequest{
				Config: map[string]interface{}{
					"url": bad.server.URL, "username": "root", "password": "candidate-password", "insecure": true,
				},
				VerifyConnection: true,
			})
			require.Error(t, err)
			require.Eventually(t, func() bool { return bad.active.Load() == 0 },
				5*time.Second, time.Millisecond, "failed verification must release its pool")
			_, err = plugin.DeleteUser(context.Background(), dbplugin.DeleteUserRequest{Username: "user"})
			require.NoError(t, err, "failed reinitialization must preserve the working client")
			require.Contains(t, plugin.SecretValues(), "working-password")
			require.NotContains(t, plugin.SecretValues(), "candidate-password")
			require.Equal(t, int64(1), good.opened.Load())
		})
	}
}

// TestElasticsearch_RequestErrorsReusePool verifies that repeated API errors do
// not abandon pools or prevent later operations from reusing their connections.
func TestElasticsearch_RequestErrorsReusePool(t *testing.T) {
	t.Parallel()
	tracked := newConnectionTrackingServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_security/role/vault-test" {
			w.WriteHeader(http.StatusBadRequest)
		}
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	})
	var plugin Elasticsearch
	t.Cleanup(func() { require.NoError(t, plugin.Close()) })
	_, err := plugin.Initialize(context.Background(), dbplugin.InitializeRequest{
		Config: map[string]interface{}{
			"url": tracked.server.URL, "username": "root", "password": "password", "insecure": true,
		},
		VerifyConnection: true,
	})
	require.NoError(t, err)
	for range 10 {
		_, err = plugin.NewUser(context.Background(), dbplugin.NewUserRequest{
			Password:   "password",
			Statements: dbplugin.Statements{Commands: []string{"{\"elasticsearch_roles\":[\"public\"]}"}},
		})
		require.Error(t, err)
		_, err = plugin.DeleteUser(context.Background(), dbplugin.DeleteUserRequest{Username: "user"})
		require.Error(t, err)
		_, err = plugin.UpdateUser(context.Background(), dbplugin.UpdateUserRequest{
			Username: "user", Password: &dbplugin.ChangePassword{NewPassword: "password"},
		})
		require.Error(t, err)
	}
	require.Equal(t, int64(1), tracked.opened.Load(), "API errors must not abandon the shared pool")
	require.NoError(t, plugin.Close())
	require.Eventually(t, func() bool { return tracked.active.Load() == 0 },
		5*time.Second, time.Millisecond)
}

// TestElasticsearch_CanceledRequest verifies that cancellation unwinds an active
// request and allows shutdown to release the remaining connections.
func TestElasticsearch_CanceledRequest(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	abort := make(chan struct{})
	tracked := newConnectionTrackingServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_password") {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Error(err)
				return
			}
			close(entered)
			select {
			case <-r.Context().Done():
			case <-abort:
			}
			return
		}
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { close(abort) })
	var plugin Elasticsearch
	t.Cleanup(func() { require.NoError(t, plugin.Close()) })
	_, err := plugin.Initialize(context.Background(), dbplugin.InitializeRequest{
		Config: map[string]interface{}{
			"url": tracked.server.URL, "username": "root", "password": "password", "insecure": true,
		},
		VerifyConnection: true,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := plugin.UpdateUser(ctx, dbplugin.UpdateUserRequest{
			Username: "user", Password: &dbplugin.ChangePassword{NewPassword: "new-password"},
		})
		result <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("password change did not reach the test server")
	}
	cancel()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not release the request")
	}
	_, err = plugin.DeleteUser(context.Background(), dbplugin.DeleteUserRequest{Username: "user"})
	require.NoError(t, err, "the client must remain usable after cancellation")
	require.NoError(t, plugin.Close())
	require.Eventually(t, func() bool { return tracked.active.Load() == 0 },
		5*time.Second, time.Millisecond)
}

// TestElasticsearch_Uninitialized verifies that operations reject an unused or
// closed plugin rather than panicking or opening a new unmanaged client.
func TestElasticsearch_Uninitialized(t *testing.T) {
	t.Parallel()
	operations := map[string]func(*Elasticsearch) error{
		"create": func(plugin *Elasticsearch) error {
			_, err := plugin.NewUser(context.Background(), dbplugin.NewUserRequest{})
			return err
		},
		"delete": func(plugin *Elasticsearch) error {
			_, err := plugin.DeleteUser(context.Background(), dbplugin.DeleteUserRequest{})
			return err
		},
		"update": func(plugin *Elasticsearch) error {
			_, err := plugin.UpdateUser(context.Background(), dbplugin.UpdateUserRequest{})
			return err
		},
	}
	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var plugin Elasticsearch
			require.NoError(t, plugin.Close(), "shutdown before initialization is safe")
			require.ErrorIs(t, operation(&plugin), errNotInitialized)
		})
	}
}

// TestElasticsearch_ConcurrentLifecycle verifies that requests, reinitialization,
// and shutdown safely coordinate ownership of the shared connection pool.
func TestElasticsearch_ConcurrentLifecycle(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tracked := newConnectionTrackingServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	})
	var plugin Elasticsearch
	t.Cleanup(func() { require.NoError(t, plugin.Close()) })
	initialize := func() error {
		_, err := plugin.Initialize(ctx, dbplugin.InitializeRequest{
			Config: map[string]interface{}{
				"url": tracked.server.URL, "username": "root", "password": "password", "insecure": true,
			},
			VerifyConnection: true,
		})
		return err
	}
	require.NoError(t, initialize())
	var workers sync.WaitGroup
	failures := make(chan error, 256)
	for worker := range 6 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 20 {
				var err error
				switch worker % 3 {
				case 0:
					_, err = plugin.NewUser(ctx, dbplugin.NewUserRequest{
						Password:   "password",
						Statements: dbplugin.Statements{Commands: []string{"{\"elasticsearch_roles\":[\"public\"]}"}},
					})
				case 1:
					_, err = plugin.DeleteUser(ctx, dbplugin.DeleteUserRequest{Username: "user"})
				case 2:
					_, err = plugin.UpdateUser(ctx, dbplugin.UpdateUserRequest{
						Username: "user", Password: &dbplugin.ChangePassword{NewPassword: "password"},
					})
				}
				if err != nil && !errors.Is(err, errNotInitialized) {
					failures <- err
				}
			}
		}()
	}
	workers.Add(2)
	go func() {
		defer workers.Done()
		for range 10 {
			if err := initialize(); err != nil {
				failures <- err
			}
		}
	}()
	go func() {
		defer workers.Done()
		for range 10 {
			if err := plugin.Close(); err != nil {
				failures <- err
			}
		}
	}()
	workers.Wait()
	close(failures)
	for err := range failures {
		require.NoError(t, err)
	}
	require.NoError(t, plugin.Close())
	require.Eventually(t, func() bool { return tracked.active.Load() == 0 },
		5*time.Second, time.Millisecond, "final shutdown must release every generation of the pool")
}
