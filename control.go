package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const ptzPulse = 250 * time.Millisecond

// V380 control messages follow the camera-v380decoder reference. They are
// written to the authenticated stream socket while its reader receives video.
func controlPacket(group, action string) (packet [16]byte, ok bool) {
	switch group {
	case "ptz":
		packet = [16]byte{0xaa, 0, 0, 0, 0xe8, 0x03, 0xe8, 0x03, 0xe8, 0x03, 0xe8, 0x03, 0, 0, 1, 0}
		switch action {
		case "left":
			binary.LittleEndian.PutUint16(packet[8:], 1001)
		case "right":
			binary.LittleEndian.PutUint16(packet[8:], 1002)
		case "up":
			binary.LittleEndian.PutUint16(packet[10:], 1003)
		case "down":
			binary.LittleEndian.PutUint16(packet[10:], 1004)
		case "stop":
		default:
			return packet, false
		}
	case "light":
		packet = [16]byte{0xc4, 0, 0, 0, 0, 0x03, 0, 0, 0, 1}
		switch action {
		case "on":
			packet[4] = 0xe9
		case "off":
			packet[4] = 0xea
		case "auto":
			packet[4] = 0xeb
		default:
			return packet, false
		}
	default:
		return packet, false
	}
	return packet, true
}

type cameraControl struct {
	mu   sync.Mutex
	conn net.Conn
}

func (c *cameraControl) attach(conn net.Conn) func() {
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
	}
}

func (c *cameraControl) send(ctx context.Context, packet [16]byte, pulse bool) error {
	if !c.mu.TryLock() {
		return fmt.Errorf("camera is processing another command")
	}
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.conn == nil {
		return fmt.Errorf("camera stream is offline")
	}
	if err := sendControlPacket(c.conn, packet); err != nil {
		return err
	}
	if pulse {
		timer := time.NewTimer(ptzPulse)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
		stop, _ := controlPacket("ptz", "stop")
		return sendControlPacket(c.conn, stop)
	}
	return nil
}

func sendControlPacket(conn net.Conn, packet [16]byte) error {
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err := conn.Write(packet[:])
	if err != nil {
		conn.Close()
		return fmt.Errorf("camera command failed: %w", err)
	}
	return nil
}

func controlHandler(controls map[string]*cameraControl) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/cameras/{camera}/{group}/{action}", func(w http.ResponseWriter, r *http.Request) {
		// Require a custom header so a browser cannot trigger controls
		// using a cross-origin form POST to the loopback listener.
		if r.Header.Get("X-V380-Control") != "1" {
			http.Error(w, "X-V380-Control header required", http.StatusForbidden)
			return
		}
		camera := controls[r.PathValue("camera")]
		group, action := r.PathValue("group"), r.PathValue("action")
		packet, ok := controlPacket(group, action)
		if camera == nil || !ok {
			http.NotFound(w, r)
			return
		}
		if err := camera.send(r.Context(), packet, group == "ptz" && action != "stop"); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func startControls(port int, controls map[string]*cameraControl, logf func(string, ...any)) (*http.Server, error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	server := &http.Server{
		Handler:           controlHandler(controls),
		ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout:       10 * time.Second,
	}
	go func() {
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			logf("camera controls stopped: %v", err)
		}
	}()
	logf("camera controls listening on http://%s", addr)
	return server, nil
}
