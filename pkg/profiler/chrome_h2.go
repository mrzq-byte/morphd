package profiler

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// runChromeH2Session drives an established TLS 1.3 connection using Chromium's
// HTTP/2 wire sequence (ClientPreface + SETTINGS + WINDOW_UPDATE, Chrome pseudo-header
// ordering, HPACK encoder, SETTINGS ACK, periodic WINDOW_UPDATE, and subresource fetches).
func runChromeH2Session(ctx context.Context, conn net.Conn, sni string) error {
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	defer conn.SetDeadline(time.Time{})

	bw := bufio.NewWriterSize(conn, 16384)
	fr := http2.NewFramer(bw, conn)
	fr.SetMaxReadFrameSize(16 * 1024 * 1024)

	var hpackBuf bytes.Buffer
	henc := hpack.NewEncoder(&hpackBuf)
	hdec := hpack.NewDecoder(65536, nil)

	encodeReqHeaders := func(path, mode, dest, referer string) []byte {
		hpackBuf.Reset()
		writeHdr := func(name, val string) {
			_ = henc.WriteField(hpack.HeaderField{Name: name, Value: val})
		}
		// Chromium pseudo-header order: :method, :authority, :scheme, :path
		writeHdr(":method", "GET")
		writeHdr(":authority", sni)
		writeHdr(":scheme", "https")
		writeHdr(":path", path)
		writeHdr("sec-ch-ua", `"Chromium";v="155", "Not_A Brand";v="24"`)
		writeHdr("sec-ch-ua-mobile", "?0")
		writeHdr("sec-ch-ua-platform", `"Windows"`)
		if mode == "navigate" {
			writeHdr("upgrade-insecure-requests", "1")
		}
		writeHdr("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36")
		if mode == "navigate" {
			writeHdr("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
			writeHdr("sec-fetch-site", "none")
		} else {
			writeHdr("accept", "*/*")
			writeHdr("sec-fetch-site", "same-origin")
		}
		writeHdr("sec-fetch-mode", mode)
		if mode == "navigate" {
			writeHdr("sec-fetch-user", "?1")
		}
		writeHdr("sec-fetch-dest", dest)
		if referer != "" {
			writeHdr("referer", referer)
		}
		writeHdr("accept-encoding", "gzip")
		writeHdr("accept-language", "en-US,en;q=0.9")
		return append([]byte(nil), hpackBuf.Bytes()...)
	}

	// 1. Opening Chrome H2 flight: Preface + SETTINGS + WINDOW_UPDATE (coalesced 70B -> 92B wire)
	if _, err := bw.WriteString(http2.ClientPreface); err != nil {
		return err
	}
	if err := fr.WriteSettings(
		http2.Setting{ID: http2.SettingHeaderTableSize, Val: 65536},
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6291456},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 262144},
	); err != nil {
		return err
	}
	if err := fr.WriteWindowUpdate(0, 15663105); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}

	// 2. Initial Stream 1 navigation GET /
	hdrBlock := encodeReqHeaders("/", "navigate", "document", "")
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hdrBlock,
		EndStream:     true,
		EndHeaders:    true,
	}); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}

	openStreams := map[uint32]bool{1: true}
	nextStreamID := uint32(3)
	subresourcesFired := false
	var stream1Body bytes.Buffer
	var stream1Gzip bool
	var connRecv uint32
	streamRecv := make(map[uint32]uint32)

	fireSubresources := func() {
		if subresourcesFired {
			return
		}
		subresourcesFired = true
		bodyBytes := stream1Body.Bytes()
		if stream1Gzip && len(bodyBytes) > 0 {
			if gr, err := gzip.NewReader(bytes.NewReader(bodyBytes)); err == nil {
				if plain, err := io.ReadAll(io.LimitReader(gr, 256*1024)); err == nil {
					bodyBytes = plain
				}
				_ = gr.Close()
			}
		}

		var paths []string
		seen := map[string]bool{"/": true}
		for _, m := range assetOrLinkRe.FindAllSubmatch(bodyBytes, -1) {
			p := string(m[1])
			if !seen[p] && !strings.HasPrefix(p, "//") {
				seen[p] = true
				paths = append(paths, p)
				if len(paths) >= 3 {
					break
				}
			}
		}
		// Generic fallbacks applicable to any HTTPS site if HTML yielded < 2 assets.
		for _, fallback := range []string{"/favicon.ico", "/robots.txt"} {
			if len(paths) >= 3 {
				break
			}
			if !seen[fallback] {
				seen[fallback] = true
				paths = append(paths, fallback)
			}
		}

		for _, p := range paths {
			sid := nextStreamID
			nextStreamID += 2
			openStreams[sid] = true
			blk := encodeReqHeaders(p, "no-cors", "empty", "https://"+sni+"/")
			if err := fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      sid,
				BlockFragment: blk,
				EndStream:     true,
				EndHeaders:    true,
			}); err != nil {
				return
			}
		}
		_ = bw.Flush()
	}

	deadline := time.Now().Add(5 * time.Second)
	for len(openStreams) > 0 && time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		if subresourcesFired {
			_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		}
		f, err := fr.ReadFrame()
		if err != nil {
			if stream1Body.Len() > 0 || !subresourcesFired {
				break
			}
			return err
		}

		switch frm := f.(type) {
		case *http2.SettingsFrame:
			if !frm.IsAck() {
				if err := fr.WriteSettingsAck(); err != nil {
					return err
				}
				if err := bw.Flush(); err != nil {
					return err
				}
			}
		case *http2.PingFrame:
			if !frm.IsAck() {
				if err := fr.WritePing(true, frm.Data); err != nil {
					return err
				}
				if err := bw.Flush(); err != nil {
					return err
				}
			}
		case *http2.HeadersFrame:
			hdec.SetEmitFunc(func(hf hpack.HeaderField) {
				if frm.StreamID == 1 && hf.Name == "content-encoding" && strings.Contains(hf.Value, "gzip") {
					stream1Gzip = true
				}
			})
			_, _ = hdec.Write(frm.HeaderBlockFragment())
			if frm.StreamEnded() {
				delete(openStreams, frm.StreamID)
				if frm.StreamID == 1 {
					fireSubresources()
				}
			}
		case *http2.DataFrame:
			dataLen := uint32(len(frm.Data()))
			if frm.StreamID == 1 && stream1Body.Len() < 256*1024 {
				stream1Body.Write(frm.Data())
				if !subresourcesFired && stream1Body.Len() >= 8192 {
					fireSubresources()
				}
			}
			if dataLen > 0 {
				connRecv += dataLen
				streamRecv[frm.StreamID] += dataLen
				flushedWU := false
				if connRecv >= 32768 {
					_ = fr.WriteWindowUpdate(0, connRecv)
					connRecv = 0
					flushedWU = true
				}
				if !frm.StreamEnded() && streamRecv[frm.StreamID] >= 32768 {
					_ = fr.WriteWindowUpdate(frm.StreamID, streamRecv[frm.StreamID])
					streamRecv[frm.StreamID] = 0
					flushedWU = true
				}
				if flushedWU {
					_ = bw.Flush()
				}
			}
			if frm.StreamEnded() {
				delete(openStreams, frm.StreamID)
				delete(streamRecv, frm.StreamID)
				if frm.StreamID == 1 {
					fireSubresources()
				}
			}
		case *http2.RSTStreamFrame:
			delete(openStreams, frm.StreamID)
			if frm.StreamID == 1 {
				fireSubresources()
			}
		case *http2.GoAwayFrame:
			return nil
		}
	}

	_ = fr.WriteGoAway(nextStreamID-2, http2.ErrCodeNo, nil)
	_ = bw.Flush()
	return nil
}
