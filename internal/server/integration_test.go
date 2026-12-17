package server_test

import (
	"Cryptography/algorithms"
	"Cryptography/internal/client"
	"Cryptography/internal/protocol"
	"Cryptography/internal/server"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func startServer(t *testing.T, dir string) *httptest.Server {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	handler, err := server.New(root)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	return s
}

func connect(t *testing.T, s *httptest.Server) *client.Client {
	t.Helper()
	api, err := client.New(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func request(t *testing.T, api *client.Client, method, path, token, contentType string, body []byte) []byte {
	t.Helper()
	result := <-api.Request(t.Context(), method, path, token, contentType, body)
	if result.Err != nil {
		t.Fatal(result.Err)
	}
	return result.Data
}

func expectError(t *testing.T, result client.Response, want string) {
	t.Helper()
	if result.Err == nil || !strings.Contains(result.Err.Error(), want) {
		t.Fatalf("ожидалась ошибка %s, получено %v", want, result.Err)
	}
}

func signIn(t *testing.T, api *client.Client, body []byte) string {
	t.Helper()
	var session protocol.Session
	data := request(t, api, http.MethodPost, "/api/login", "", "application/json", body)
	if err := json.Unmarshal(data, &session); err != nil || len(session.Token) != 64 {
		t.Fatalf("некорректная сессия, ошибка %v", err)
	}
	return session.Token
}

func TestFileAPI(t *testing.T) {
	dir := t.TempDir()
	s := startServer(t, dir)
	api := connect(t, s)
	alice := []byte(`{"login":"alice","password":"test-password-alice"}`)
	bob := []byte(`{"login":"bob","password":"test-password-bob"}`)
	expectError(t, <-api.Request(t.Context(), "GET", "/api/files", "", "", nil), "HTTP 401")
	request(t, api, "POST", "/api/register", "", "application/json", alice)
	request(t, api, "POST", "/api/register", "", "application/json", bob)
	expectError(t, <-api.Request(t.Context(), "POST", "/api/register", "", "application/json", alice), "HTTP 409")
	expectError(t, <-api.Request(t.Context(), "POST", "/api/login", "", "application/json", []byte(`{"login":"alice","password":"wrong-password"}`)), "HTTP 401")

	token, other := signIn(t, api, alice), signIn(t, api, bob)
	key := bytes.Repeat([]byte{0xA3}, 32)
	plain := []byte("Тестовый файл\x00\xff\x00")
	encrypted, err := algorithms.SealFileData(plain, key, algorithms.MAGENTAAlgorithm, algorithms.RandomDelta, algorithms.Zeros)
	if err != nil {
		t.Fatal(err)
	}
	expectError(t, <-api.Request(t.Context(), "POST", "/api/files?name=bad", token, "application/octet-stream", plain), "HTTP 400")
	var file protocol.File
	data := request(t, api, "POST", "/api/files?name=sample.bin", token, "application/octet-stream", encrypted)
	if err = json.Unmarshal(data, &file); err != nil || file.Name != "sample.bin" || file.Size != int64(len(encrypted)) {
		t.Fatalf("метаданные файла: %+v (%v)", file, err)
	}
	stored, err := os.ReadFile(filepath.Join(dir, strings.TrimPrefix(file.Path, "/")))
	if err != nil || !bytes.Equal(stored, encrypted) || bytes.Contains(stored, key) || bytes.Contains(stored, plain) {
		t.Fatalf("неверное содержимое хранилища: %v", err)
	}

	endpoint := "/api/files/" + file.ID
	foreignList := api.Request(t.Context(), "GET", "/api/files", other, "", nil)
	foreignRead := api.Request(t.Context(), "GET", endpoint, other, "", nil)
	foreignDelete := api.Request(t.Context(), "DELETE", endpoint, other, "", nil)
	if response := <-foreignList; response.Err != nil || string(bytes.TrimSpace(response.Data)) != "[]" {
		t.Fatal("другому пользователю доступен чужой список")
	}
	expectError(t, <-foreignRead, "HTTP 404")
	expectError(t, <-foreignDelete, "HTTP 404")
	expectError(t, <-api.Request(t.Context(), "GET", "/api/files/%2e%2e%2fusers", token, "", nil), "HTTP 404")

	s.Close()
	api = connect(t, startServer(t, dir))
	token = signIn(t, api, alice)
	var listed []protocol.File
	data = request(t, api, "GET", "/api/files", token, "", nil)
	if err = json.Unmarshal(data, &listed); err != nil || len(listed) != 1 || listed[0] != file {
		t.Fatal("список после перезапуска", err)
	}
	received := request(t, api, "GET", endpoint, token, "", nil)
	restored, err := algorithms.OpenFileData(received, key)
	if err != nil || !bytes.Equal(restored, plain) {
		t.Fatalf("восстановление: %X %v", restored, err)
	}
	request(t, api, "DELETE", endpoint, token, "", nil)
	expectError(t, <-api.Request(t.Context(), "GET", endpoint, token, "", nil), "HTTP 404")
	if _, err = os.Stat(filepath.Join(dir, strings.TrimPrefix(file.Path, "/"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("удалённый файл на диске: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	canceled := <-api.Request(ctx, "GET", "/api/files", token, "", nil)
	if !errors.Is(canceled.Err, context.Canceled) {
		t.Fatalf("отмена запроса: %v", canceled.Err)
	}
}
