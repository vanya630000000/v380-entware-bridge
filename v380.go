package main

// V380 proprietary-protocol client (LAN mode) for Xiongmai-based V380 Pro
// cameras (deviceVersion > 30, AES-128-ECB encrypted stream).
//
// Ported from the reference C# implementation (felipemarques/camera-v380decoder,
// src/V380Client.cs), which was verified to work against this exact camera
// (firmware Hw_HsXMQQFC_WF_QQ_20240806). Only the LAN path is ported: we connect
// straight to the camera IP on TCP 8800, never to the macrovideo cloud.
//
// The client logs in (cmd 1167 -> 1168), opens a stream (cmd 301 -> 401),
// starts it (cmd 303), derives the per-session AES key from the auth ticket,
// decrypts the video payload (first 64 bytes of every 80-byte run), extracts
// the H.264/H.265 Annex-B elementary stream and hands complete access units to
// a VideoSink. No transcoding: the codec the camera produces is passed through.

import (
	"context"
	"crypto/aes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"time"
)

// VideoSink receives decoded access units from a camera. codec is "h265" or
// "h264". nalus are the raw NAL units of one access unit (no start codes).
type VideoSink interface {
	// fps is the camera-reported frame rate for this access unit (may be 0).
	PushAU(codec string, nalus [][]byte, keyframe bool, fps uint16)
}

// Camera is one camera's configuration.
type Camera struct {
	Name     string `json:"name"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	ID       uint32 `json:"id"`
	User     string `json:"user"`
	Pass     string `json:"pass"`
	Quality  string `json:"quality"`  // "sd" or "hd"
	NoAudio  bool   `json:"no_audio"` // if true, request audio off (default: on, matching reference handshake; audio frames are dropped either way)
	Channels *int   `json:"channels"` // nil or 1 passes the full frame through

	control *cameraControl
}

func (c *Camera) qualityCode() uint32 {
	if c.Quality == "hd" || c.Quality == "HD" {
		return 1
	}
	return 0
}

func (c *Camera) port() int {
	if c.Port == 0 {
		return 8800
	}
	return c.Port
}

// client holds per-connection state.
type client struct {
	cam  *Camera
	sink VideoSink
	log  func(format string, a ...any)

	authTicket  uint32
	sessionID   uint32
	devVersion  uint16
	commVersion uint16
	aesKey      [16]byte
}

// Run connects and streams until ctx is cancelled, reconnecting on errors.
func (c *Camera) Run(ctx context.Context, sink VideoSink, logf func(string, ...any)) {
	c.reconnect(ctx, logf, func(ctx context.Context) error {
		return (&client{cam: c, sink: sink, log: logf}).session(ctx)
	})
}

func (c *Camera) reconnect(ctx context.Context, logf func(string, ...any), session func(context.Context) error) {
	logf("[%s] starting: %s:%d id=%d quality=%s", c.Name, c.IP, c.port(), c.ID, c.Quality)
	for ctx.Err() == nil {
		if err := session(ctx); err != nil && ctx.Err() == nil {
			logf("[%s] session ended: %v", c.Name, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (c *client) session(ctx context.Context) error {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	// --- auth (cmd 1167) ---
	ac, err := dialer.DialContext(ctx, "tcp", addr(c.cam.IP, c.cam.port()))
	if err != nil {
		return fmt.Errorf("auth connect: %w", err)
	}
	stopAuth := context.AfterFunc(ctx, func() { ac.Close() })
	ticket, session, ver, err := c.auth(ac)
	stopAuth()
	ac.Close()
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	c.authTicket, c.sessionID, c.devVersion = ticket, session, ver
	c.log("[%s] auth OK ticket=%d (0x%X) deviceVersion=%d", c.cam.Name, ticket, ticket, ver)

	// --- stream login (cmd 301) ---
	sc, err := dialer.DialContext(ctx, "tcp", addr(c.cam.IP, c.cam.port()))
	if err != nil {
		return fmt.Errorf("stream connect: %w", err)
	}
	defer sc.Close()
	stopStream := context.AfterFunc(ctx, func() { sc.Close() })
	defer stopStream()
	if tc, ok := sc.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	if err := c.streamLogin(sc); err != nil {
		return fmt.Errorf("stream login: %w", err)
	}
	if c.devVersion > 30 {
		c.generateMediaKey(c.authTicket)
		c.log("[%s] media key %X", c.cam.Name, c.aesKey[:])
	}

	// --- start stream (cmd 303) ---
	if err := c.startStream(sc); err != nil {
		return fmt.Errorf("start stream: %w", err)
	}
	c.log("[%s] stream started (quality=%s, decrypt=%v, commVersion=%d)",
		c.cam.Name, c.cam.Quality, c.devVersion > 30, c.commVersion)

	if c.cam.control != nil {
		detach := c.cam.control.attach(sc)
		defer detach()
	}
	return c.receiveFrames(ctx, sc)
}

// auth performs the 1167 -> 1168 handshake and returns ticket, session, version.
func (c *client) auth(conn net.Conn) (ticket, session uint32, version uint16, err error) {
	encPw := generatePassword(c.cam.Pass)
	user := []byte(c.cam.User)

	cmd := make([]byte, 520)
	binary.LittleEndian.PutUint32(cmd[0:], 1167)
	binary.LittleEndian.PutUint32(cmd[4:], 120) // unknown1 (LAN)
	cmd[8] = 31                                 // unknown2 (version)
	binary.LittleEndian.PutUint32(cmd[9:], 1)   // unknown3
	binary.LittleEndian.PutUint32(cmd[13:], c.cam.ID)
	copyMax(cmd[49:], user, 32)
	copyMax(cmd[81:], encPw, 64)

	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write(cmd); err != nil {
		return 0, 0, 0, fmt.Errorf("send: %w", err)
	}
	resp, err := readAtLeast(conn, 256, 58, 5*time.Second)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("recv: %w", err)
	}
	if cmdID := binary.LittleEndian.Uint32(resp[0:]); cmdID != 1168 {
		return 0, 0, 0, fmt.Errorf("unexpected cmd %d (want 1168)", cmdID)
	}
	switch result := binary.LittleEndian.Uint32(resp[4:]); result {
	case 1001:
		// success
	case 1011:
		return 0, 0, 0, fmt.Errorf("invalid username")
	case 1012:
		return 0, 0, 0, fmt.Errorf("invalid password")
	case 1018:
		return 0, 0, 0, fmt.Errorf("invalid device id")
	default:
		return 0, 0, 0, fmt.Errorf("login failed result=%d", result)
	}
	version = uint16(resp[12])
	ticket = binary.LittleEndian.Uint32(resp[13:])
	session = binary.LittleEndian.Uint32(resp[17:])
	return ticket, session, version, nil
}

// streamLogin performs the 301 -> 401 handshake and records stream parameters.
func (c *client) streamLogin(conn net.Conn) error {
	cmd := make([]byte, 256)
	binary.LittleEndian.PutUint32(cmd[0:], 301)
	binary.LittleEndian.PutUint32(cmd[4:], c.cam.ID)
	binary.LittleEndian.PutUint32(cmd[8:], 0)   // unknown1
	binary.LittleEndian.PutUint16(cmd[12:], 20) // unknown2
	binary.LittleEndian.PutUint32(cmd[14:], c.authTicket)
	audio := uint32(4097) // on (matches the proven reference handshake)
	if c.cam.NoAudio {
		audio = 4096 // off
	}
	binary.LittleEndian.PutUint32(cmd[22:], audio)
	binary.LittleEndian.PutUint32(cmd[26:], c.cam.qualityCode())

	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(cmd); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	resp, err := readAtLeast(conn, 412, 25, 5*time.Second)
	if err != nil {
		return fmt.Errorf("recv: %w", err)
	}
	if cmdID := binary.LittleEndian.Uint32(resp[0:]); cmdID != 401 {
		return fmt.Errorf("unexpected cmd %d (want 401)", cmdID)
	}
	if result := int32(binary.LittleEndian.Uint32(resp[4:])); result == -11 || result == -12 {
		return fmt.Errorf("stream login refused result=%d", result)
	}
	c.commVersion = binary.LittleEndian.Uint16(resp[8:])
	return nil
}

func (c *client) startStream(conn net.Conn) error {
	cmd := make([]byte, 256)
	binary.LittleEndian.PutUint32(cmd[0:], 303)
	binary.LittleEndian.PutUint16(cmd[4:], 0x3001)
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(cmd)
	return err
}

func (c *client) generateMediaKey(ticket uint32) {
	binary.LittleEndian.PutUint32(c.aesKey[0:], ticket)
	binary.LittleEndian.PutUint64(c.aesKey[4:], 0x618123462c14795c)
	binary.LittleEndian.PutUint32(c.aesKey[12:], 0x82800df0)
}

// receiveFrames reads fragment packets, reassembles access units and emits video.
func (c *client) receiveFrames(ctx context.Context, conn net.Conn) error {
	needDecrypt := c.devVersion > 30

	var (
		frag         []byte
		frameTotal   uint16
		nextFragment uint16
		frameStart   byte
		assembling   bool
		hdr          = make([]byte, 12)
		payload      = make([]byte, 65536)
	)

	for ctx.Err() == nil {
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if err := readFull(conn, hdr); err != nil {
			return fmt.Errorf("read header: %w", err)
		}
		if hdr[0] != 0x7F {
			continue
		}
		typ := hdr[1]
		totalFrame := binary.LittleEndian.Uint16(hdr[3:])
		curFrame := binary.LittleEndian.Uint16(hdr[5:])
		payLen := binary.LittleEndian.Uint16(hdr[7:])

		if payLen == 0 || payLen > 20000 || totalFrame == 0 || curFrame >= totalFrame {
			continue
		}
		if int(payLen) > len(payload) {
			payload = make([]byte, payLen)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if err := readFull(conn, payload[:payLen]); err != nil {
			return fmt.Errorf("read payload: %w", err)
		}
		if typ == 0x5B { // control/keepalive
			continue
		}

		if curFrame == 0 || !assembling || totalFrame != frameTotal || curFrame != nextFragment {
			frag = frag[:0]
			frameTotal = totalFrame
			nextFragment = 0
			frameStart = typ
			assembling = true
		}
		frag = append(frag, payload[:payLen]...)
		nextFragment = curFrame + 1

		if curFrame != totalFrame-1 {
			continue
		}
		if len(frag) < 16 {
			frag = frag[:0]
			assembling = false
			continue
		}
		full := make([]byte, len(frag))
		copy(full, frag)
		frag = frag[:0]
		assembling = false

		c.handleFrame(frameStart, full, needDecrypt)
	}
	return ctx.Err()
}

func (c *client) handleFrame(rawType byte, full []byte, needDecrypt bool) {
	// Drop audio frame types (0x1A live ADPCM, 0x16 G711). Video only.
	if rawType == 0x1A || rawType == 0x16 {
		return
	}
	var fps uint16
	if len(full) >= 8 {
		fps = binary.LittleEndian.Uint16(full[6:])
	}
	normalized, ok := c.extractVideo(full, needDecrypt)
	if !ok {
		return
	}
	nalus := splitAnnexB(normalized)
	if len(nalus) == 0 {
		return
	}
	codec, key := classify(nalus)
	if codec == "" {
		return
	}
	c.sink.PushAU(codec, nalus, key, fps)
}

// extractVideo recovers the Annex-B elementary stream from one assembled frame.
//
// For this firmware the media header is exactly 16 bytes, so offset 16 (after
// AES decryption) is the authoritative payload start. We use that deterministic
// path first: it avoids the reference's multi-offset scoring picking a wrong
// header size on inter-frames (which only carry a single slice NAL and give the
// scorer little to latch onto, producing occasional corrupted frames). The
// scoring heuristic is kept only as a fallback for frames the primary path can't
// classify (e.g. a different header layout on other firmware).
func (c *client) extractVideo(full []byte, needDecrypt bool) ([]byte, bool) {
	if p, ok := c.candidateAt(full, 16, needDecrypt); ok {
		return p, true
	}

	bestScore := -1 << 30
	var best []byte
	for _, off := range []int{0, 4, 8, 12, 16, 20} {
		if len(full) <= off {
			continue
		}
		direct := make([]byte, len(full)-off)
		copy(direct, full[off:])

		var cands [][]byte
		if needDecrypt && len(direct) >= 16 {
			dec := make([]byte, len(direct))
			copy(dec, direct)
			if c.commVersion == 21 {
				c.decryptPre2k(dec)
			} else {
				c.decryptVideo(dec)
			}
			cands = append(cands, dec)
		}
		cands = append(cands, direct)

		for _, cand := range cands {
			norm, ok := normalizeVideo(cand)
			if !ok {
				continue
			}
			if s := scoreVideo(norm); s > bestScore {
				bestScore = s
				best = norm
			}
		}
	}
	if best != nil {
		return best, true
	}
	return nil, false
}

// candidateAt strips off bytes, decrypts (if needed), normalizes to the first
// Annex-B start code and accepts the result only if it looks like real video
// (at least one plausible NAL). Returns false so the caller can fall back.
func (c *client) candidateAt(full []byte, off int, needDecrypt bool) ([]byte, bool) {
	if len(full) <= off {
		return nil, false
	}
	buf := make([]byte, len(full)-off)
	copy(buf, full[off:])
	if needDecrypt && len(buf) >= 16 {
		if c.commVersion == 21 {
			c.decryptPre2k(buf)
		} else {
			c.decryptVideo(buf)
		}
	}
	norm, ok := normalizeVideo(buf)
	if !ok {
		return nil, false
	}
	if scoreVideo(norm) <= 0 {
		return nil, false
	}
	return norm, true
}

// --- AES-128-ECB decryption ---------------------------------------------------

func (c *client) decryptVideo(data []byte) {
	block, err := aes.NewCipher(c.aesKey[:])
	if err != nil {
		return
	}
	n := len(data)
	for off := 0; off+64 <= n; off += 80 {
		for i := 0; i < 4; i++ {
			p := off + i*16
			block.Decrypt(data[p:p+16], data[p:p+16])
		}
	}
}

func (c *client) decryptPre2k(data []byte) {
	block, err := aes.NewCipher(c.aesKey[:])
	if err != nil {
		return
	}
	n := (len(data) / 16) * 16
	for i := 0; i < n; i += 16 {
		block.Decrypt(data[i:i+16], data[i:i+16])
	}
}

// generatePassword reproduces the reference GeneratePassword: AES-128-ECB
// encrypt a 48-byte zero-padded password with the static key then a random key;
// wire form is randomKey(16) || encrypted(48).
func generatePassword(pw string) []byte {
	staticKey := []byte("macrovideo+*#!^@")
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	rk := make([]byte, 16)
	for i := range rk {
		rk[i] = chars[rand.Intn(len(chars))]
	}
	pad := make([]byte, 48)
	copy(pad, []byte(pw))

	enc := func(key []byte) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return
		}
		for i := 0; i < 48; i += 16 {
			block.Encrypt(pad[i:i+16], pad[i:i+16])
		}
	}
	enc(staticKey)
	enc(rk)

	out := make([]byte, 64)
	copy(out[0:], rk)
	copy(out[16:], pad)
	return out
}

// --- Annex-B helpers ----------------------------------------------------------

// normalizeVideo finds the first plausible start code within the first 128 bytes
// and returns the payload from there, prefixed so it begins with 00 00 00 01.
func normalizeVideo(p []byte) ([]byte, bool) {
	start := findStartCode(p)
	if start < 0 {
		return nil, false
	}
	if p[start] == 0 && p[start+1] == 0 && p[start+2] == 1 { // 3-byte start code
		out := make([]byte, len(p)-start+1)
		out[0] = 0
		copy(out[1:], p[start:])
		return out, true
	}
	out := make([]byte, len(p)-start)
	copy(out, p[start:])
	return out, true
}

func findStartCode(p []byte) int {
	limit := len(p) - 4
	if limit > 128 {
		limit = 128
	}
	for i := 0; i <= limit; i++ {
		if p[i] == 0 && p[i+1] == 0 && p[i+2] == 0 && p[i+3] == 1 {
			if likelyNalHeader(p, i+4) {
				return i
			}
		}
		if p[i] == 0 && p[i+1] == 0 && p[i+2] == 1 {
			if likelyNalHeader(p, i+3) {
				return i
			}
		}
	}
	return -1
}

func likelyNalHeader(p []byte, i int) bool {
	if i >= len(p) {
		return false
	}
	b := p[i]
	if t := b & 0x1F; t > 0 && t < 24 { // H264
		return true
	}
	t := (b >> 1) & 0x3F // H265
	return t > 0 && t < 48
}

func scoreVideo(p []byte) int {
	score, nalCount, paramSets, idr := 0, 0, 0, 0
	i := 0
	for i < len(p)-4 && nalCount < 12 {
		sc := nextStartCode(p, i)
		if sc < 0 {
			break
		}
		scLen := 4
		if p[sc+2] == 1 {
			scLen = 3
		}
		nalStart := sc + scLen
		if !likelyNalHeader(p, nalStart) {
			i = sc + 1
			score -= 20
			continue
		}
		nalCount++
		b := p[nalStart]
		h264 := b & 0x1F
		h265 := (b >> 1) & 0x3F
		if h264 == 7 || h264 == 8 || h265 == 32 || h265 == 33 || h265 == 34 {
			paramSets++
			score += 50
		}
		if h264 == 5 || h265 == 19 || h265 == 20 {
			idr++
			score += 30
		}
		score += 10
		i = nalStart + 1
	}
	if nalCount == 0 {
		return -1 << 30
	}
	score += nalCount*5 + paramSets*40 + idr*20
	return score
}

func nextStartCode(p []byte, from int) int {
	for i := from; i+3 < len(p); i++ {
		if p[i] == 0 && p[i+1] == 0 {
			if p[i+2] == 1 {
				return i
			}
			if p[i+2] == 0 && p[i+3] == 1 {
				return i
			}
		}
	}
	return -1
}

// splitAnnexB splits an Annex-B byte stream into NAL units (without start codes).
func splitAnnexB(p []byte) [][]byte {
	var nalus [][]byte
	i := 0
	// skip to first start code
	first := nextStartCode(p, 0)
	if first < 0 {
		return nil
	}
	i = first
	for i < len(p) {
		scLen := 4
		if i+2 < len(p) && p[i+2] == 1 {
			scLen = 3
		}
		nalStart := i + scLen
		if nalStart >= len(p) {
			break
		}
		next := nextStartCode(p, nalStart)
		var end int
		if next < 0 {
			end = len(p)
		} else {
			end = next
		}
		if end > nalStart {
			nalu := make([]byte, end-nalStart)
			copy(nalu, p[nalStart:end])
			nalus = append(nalus, nalu)
		}
		if next < 0 {
			break
		}
		i = next
	}
	return nalus
}

// classify returns the codec ("h265"/"h264") and whether the AU is a keyframe.
func classify(nalus [][]byte) (codec string, keyframe bool) {
	isH265 := false
	isH264 := false
	for _, n := range nalus {
		if len(n) == 0 {
			continue
		}
		b := n[0]
		h265 := (b >> 1) & 0x3F
		h264 := b & 0x1F
		switch h265 {
		case 32, 33, 34: // VPS/SPS/PPS
			isH265 = true
		case 19, 20: // IDR
			isH265 = true
			keyframe = true
		}
		switch h264 {
		case 7, 8: // SPS/PPS
			isH264 = true
		case 5: // IDR
			isH264 = true
			keyframe = true
		}
	}
	switch {
	case isH265:
		return "h265", keyframe
	case isH264:
		return "h264", keyframe
	default:
		// No param/IDR NALs this AU; infer from first NAL's H265 range.
		b := nalus[0][0]
		if t := (b >> 1) & 0x3F; t > 0 && t < 48 {
			return "h265", keyframe
		}
		if t := b & 0x1F; t > 0 && t < 24 {
			return "h264", keyframe
		}
		return "", false
	}
}

// --- small net/byte helpers ---------------------------------------------------

func addr(ip string, port int) string { return fmt.Sprintf("%s:%d", ip, port) }

func copyMax(dst, src []byte, max int) {
	n := len(src)
	if n > max {
		n = max
	}
	copy(dst[:n], src[:n])
}

func readFull(conn net.Conn, buf []byte) error {
	off := 0
	for off < len(buf) {
		n, err := conn.Read(buf[off:])
		if n > 0 {
			off += n
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// readAtLeast reads until at least min bytes are buffered (or deadline), then
// returns what arrived (up to max). The camera sends whole control packets at
// once, so one Read typically yields the full response.
func readAtLeast(conn net.Conn, max, min int, timeout time.Duration) ([]byte, error) {
	buf := make([]byte, max)
	off := 0
	conn.SetReadDeadline(time.Now().Add(timeout))
	for off < min {
		n, err := conn.Read(buf[off:])
		if n > 0 {
			off += n
		}
		if err != nil {
			if off >= min {
				break
			}
			return nil, err
		}
	}
	return buf[:off], nil
}
