// Copyright (c) 2022 The Parca Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The signed URL client must negotiate HTTP/1.1 even when the server also
// offers HTTP/2. If the client offers "h2" in ALPN, the server picks it and
// then rejects the HTTP/1.1 request sent on that connection.
func TestUploadViaSignedURLNegotiatesHTTP1(t *testing.T) {
	const size = 4 << 20

	type request struct {
		alpn          string
		proto         string
		contentLength int64
		chunked       bool
		received      int64
	}
	got := make(chan request, 1)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got <- request{
			alpn:          r.TLS.NegotiatedProtocol,
			proto:         r.Proto,
			contentLength: r.ContentLength,
			chunked:       len(r.TransferEncoding) > 0,
			received:      n,
		}
	}))
	// Offer both protocols, like GCS and api.polarsignals.com do. With h2
	// alone, httptest would skip ALPN for a client that only offers
	// http/1.1.
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	defer srv.Close()

	client := newSignedURLClient()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", client.Transport)
	}
	// Trust the test server without replacing the client's TLS config, which
	// carries the ALPN protocols under test.
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = roots

	body := bytes.Repeat([]byte{0xab}, size)
	if err := uploadViaSignedURL(context.Background(), client, srv.URL+"/upload", bytes.NewReader(body), size); err != nil {
		t.Fatalf("upload: %v", err)
	}

	r := <-got
	if r.alpn != "http/1.1" {
		t.Errorf("negotiated ALPN %q, want %q", r.alpn, "http/1.1")
	}
	if r.proto != "HTTP/1.1" {
		t.Errorf("request protocol %q, want HTTP/1.1", r.proto)
	}
	if r.contentLength != size || r.chunked {
		t.Errorf("Content-Length %d (chunked %v), want %d without chunking", r.contentLength, r.chunked, size)
	}
	if r.received != size {
		t.Errorf("server received %d bytes, want %d", r.received, size)
	}
}
