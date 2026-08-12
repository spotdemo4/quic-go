package self_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

// This test tests the HTTP/3 raw connection functionality,
// which is primarily used by WebTransport.
func TestHTTPRawConn(t *testing.T) {
	const magicValue = 0x123456

	synctest.Test(t, func(t *testing.T) {
		const rtt = 10 * time.Millisecond

		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, rtt)
		defer closeFn(t)

		ln, err := quic.ListenEarly(
			serverPacketConn,
			http3.ConfigureTLSConfig(getTLSConfig()),
			getQuicConfig(&quic.Config{EnableDatagrams: true}),
		)
		require.NoError(t, err)
		defer ln.Close()

		start := time.Now()

		mux := http.NewServeMux()
		mux.HandleFunc("/data", func(w http.ResponseWriter, r *http.Request) { w.Write(PRData) })
		server := &http3.Server{
			Handler:         mux,
			EnableDatagrams: true,
		}
		defer server.Close()

		// run the server in a separate Goroutine, so we can make sure that SETTINGS are sent in 0.5-RTT data
		errChan := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			serverConn, err := ln.Accept(ctx)
			if err != nil {
				errChan <- err
				return
			}

			rawServerConn, err := server.NewRawServerConn(serverConn)
			if err != nil {
				errChan <- err
				return
			}
			var wg sync.WaitGroup
			// accept and handle unidirectional streams opened by the client
			wg.Go(func() {
				for {
					str, err := serverConn.AcceptUniStream(context.Background())
					if err != nil {
						return
					}
					go rawServerConn.HandleUnidirectionalStream(str)
				}
			})
			// accept and handle bidirectional streams opened by the client
			wg.Go(func() {
				for {
					str, err := serverConn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					v, _ := quicvarint.Peek(str)
					if v == magicValue {
						go func() {
							// read the previously peeked value
							quicvarint.Read(quicvarint.NewReader(str))
							defer str.Close()
							io.Copy(str, str)
						}()
					} else {
						go rawServerConn.HandleRequestStream(str)
					}
				}
			})
			wg.Wait()
			<-serverConn.Context().Done()
			errChan <- nil
		}()

		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		clientConn, err := quic.Dial(
			ctx,
			clientPacketConn,
			serverPacketConn.LocalAddr(),
			http3.ConfigureTLSConfig(getTLSClientConfig()),
			getQuicConfig(&quic.Config{EnableDatagrams: true}),
		)
		require.NoError(t, err)
		defer clientConn.CloseWithError(0, "")

		tr := &http3.Transport{
			EnableDatagrams: true,
		}
		rawClientConn := tr.NewRawClientConn(clientConn)
		// accept and handle unidirectional streams opened by the server
		go func() {
			for {
				str, err := clientConn.AcceptUniStream(ctx)
				if err != nil {
					return
				}
				go rawClientConn.HandleUnidirectionalStream(str)
			}
		}()

		select {
		case <-rawClientConn.ReceivedSettings():
			settings := rawClientConn.Settings()
			require.True(t, settings.EnableDatagrams)
			// the server sends SETTINGS in 0.5-RTT data, so they should be received after 1 RTT
			require.Equal(t, rtt, time.Since(start))
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for HTTP/3 settings")
		}

		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s/data", serverPacketConn.LocalAddr().(*net.UDPAddr)), nil)
		require.NoError(t, err)
		reqStr, err := rawClientConn.OpenRequestStream(ctx)
		require.NoError(t, err)
		require.NoError(t, reqStr.SendRequestHeader(req))
		resp, err := reqStr.ReadResponse()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, PRData, data)
		require.NoError(t, resp.Body.Close())

		str, err := clientConn.OpenStream()
		require.NoError(t, err)
		b := quicvarint.Append(nil, magicValue)
		b = append(b, []byte("lorem ipsum dolor sit amet")...)
		_, err = str.Write(b)
		require.NoError(t, err)
		require.NoError(t, str.Close())
		data, err = io.ReadAll(str)
		require.NoError(t, err)
		require.Equal(t, []byte("lorem ipsum dolor sit amet"), data)

		clientConn.CloseWithError(0, "")
		select {
		case err := <-errChan:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for server to close")
		}
	})
}

func TestHTTPRawConnNegotiatedServerSettings(t *testing.T) {
	const (
		peerSettingID     = 0x22
		peerSettingValue  = 0x23
		localSettingID    = 0x24
		localSettingValue = 0x25
	)

	synctest.Test(t, func(t *testing.T) {
		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, 10*time.Millisecond)
		defer closeFn(t)

		ln, err := quic.ListenEarly(
			serverPacketConn,
			http3.ConfigureTLSConfig(getTLSConfig()),
			getQuicConfig(nil),
		)
		require.NoError(t, err)
		defer ln.Close()

		rawServerConnChan := make(chan *http3.RawServerConn, 1)
		selectorCalled := make(chan *http3.Settings, 1)
		selectorCalls := 0
		selected := map[uint64]uint64{localSettingID: localSettingValue}
		errChan := make(chan error, 1)
		go func() {
			serverConn, err := ln.Accept(context.Background())
			if err != nil {
				errChan <- err
				return
			}
			var rawServerConn *http3.RawServerConn
			rawServerConn, err = (&http3.Server{}).NewRawServerConnWithOptions(
				serverConn,
				http3.RawServerConnOptions{
					SelectAdditionalSettings: func(settings *http3.Settings) (map[uint64]uint64, error) {
						selectorCalls++
						select {
						case <-rawServerConn.SettingsSent():
							errChan <- fmt.Errorf("local settings completion published before selector returned")
						default:
						}
						selectorCalled <- settings
						return selected, nil
					},
				},
			)
			if err != nil {
				errChan <- err
				return
			}
			rawServerConnChan <- rawServerConn
			str, err := serverConn.AcceptUniStream(context.Background())
			if err != nil {
				errChan <- err
				return
			}
			rawServerConn.HandleUnidirectionalStream(str)
			<-serverConn.Context().Done()
			errChan <- nil
		}()

		clientConn, err := quic.Dial(
			context.Background(),
			clientPacketConn,
			serverPacketConn.LocalAddr(),
			http3.ConfigureTLSConfig(getTLSClientConfig()),
			getQuicConfig(nil),
		)
		require.NoError(t, err)

		rawServerConn := <-rawServerConnChan
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		_, err = clientConn.AcceptUniStream(ctx)
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded, "server sent SETTINGS before receiving peer SETTINGS")

		rawClientConn := (&http3.Transport{
			AdditionalSettings: map[uint64]uint64{peerSettingID: peerSettingValue},
		}).NewRawClientConn(clientConn)

		settingsStr, err := clientConn.AcceptUniStream(context.Background())
		require.NoError(t, err)
		go rawClientConn.HandleUnidirectionalStream(settingsStr)

		peerSettings := <-selectorCalled
		require.Equal(t, 1, selectorCalls)
		require.EqualValues(t, peerSettingValue, peerSettings.Other[peerSettingID])
		<-rawServerConn.ReceivedSettings()
		<-rawServerConn.SettingsSent()
		require.NoError(t, rawServerConn.SettingsSendError())
		selected[localSettingID] = 0xdead
		<-rawClientConn.ReceivedSettings()
		require.EqualValues(t, localSettingValue, rawClientConn.Settings().Other[localSettingID])
		require.NoError(t, clientConn.CloseWithError(0, ""))
		require.NoError(t, <-errChan)
	})
}
