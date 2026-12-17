package client

import (
	"Cryptography/internal/protocol"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	base string
	http *http.Client
}

type Response struct {
	Data []byte
	Err  error
}

func New(address string) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "http" && u.Scheme != "https") || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("укажите адрес сервера вида http://127.0.0.1:8080")
	}
	host := u.Hostname()
	if u.Scheme == "http" && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return nil, fmt.Errorf("для удалённого сервера укажите HTTPS")
	}
	return &Client{
		base: strings.TrimRight(address, "/"),
		http: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (c *Client) Request(ctx context.Context, method, path, token, contentType string, body []byte) <-chan Response {
	result := make(chan Response, 1)
	body = append([]byte(nil), body...)
	go func() {
		defer close(result)
		data, err := c.request(ctx, method, path, token, contentType, body)
		result <- Response{Data: data, Err: err}
	}()
	return result
}

func (c *Client) request(ctx context.Context, method, path, token, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	response, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, protocol.MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > protocol.MaxFileSize {
		return nil, fmt.Errorf("слишком большой ответ сервера")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var problem protocol.Error
		if json.Unmarshal(data, &problem) == nil && problem.Message != "" {
			return nil, fmt.Errorf("HTTP %d: %s", response.StatusCode, problem.Message)
		}
		return nil, fmt.Errorf("сервер вернул HTTP %d", response.StatusCode)
	}
	return data, nil
}
