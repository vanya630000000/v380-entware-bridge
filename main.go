package main

// v380bridge: re-serves V380 (Xiongmai) cameras as standard RTSP, decrypting
// the proprietary AES-encrypted stream on the fly and passing the native
// H.265/H.264 codec through without transcoding. Designed to run on an ARM64
// Entware router feeding an NVR.
//
// NVR URL per camera:  rtsp://<router-ip>:<listen-port>/<camera-name>

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/bluenviron/gortsplib/v4"
	"github.com/bluenviron/gortsplib/v4/pkg/base"
	"github.com/bluenviron/gortsplib/v4/pkg/description"
	"github.com/bluenviron/gortsplib/v4/pkg/format"
	"github.com/bluenviron/gortsplib/v4/pkg/format/rtph264"
	"github.com/bluenviron/gortsplib/v4/pkg/format/rtph265"
	"github.com/pion/rtp"
)

// Config is the top-level config.json structure.
type Config struct {
	Listen  string   `json:"listen"`
	Cameras []Camera `json:"cameras"`
}

// camStream holds the RTSP server stream for one camera, created lazily once the
// codec and its parameter sets are known. It implements VideoSink.
type camStream struct {
	name   string
	server *gortsplib.Server
	logf   func(string, ...any)

	mu      sync.RWMutex
	stream  *gortsplib.ServerStream
	media   *description.Media
	encH265 *rtph265.Encoder
	encH264 *rtph264.Encoder

	// collected H.265/H.264 parameter sets
	vps, sps, pps []byte

	started       bool
	codec         string
	randStart     uint32
	frameCount    uint64
	ticksPerFrame uint32
}

func (cs *camStream) getStream() *gortsplib.ServerStream {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.stream
}

// PushAU implements VideoSink: collect parameter sets, lazily start the RTSP
// stream, then RTP-encode and broadcast the access unit.
func (cs *camStream) PushAU(codec string, nalus [][]byte, keyframe bool, fps uint16) {
	cs.collectParams(codec, nalus)

	cs.mu.RLock()
	started := cs.started
	cs.mu.RUnlock()

	if !started {
		if !cs.tryStart(codec, fps) {
			return // not enough parameter sets yet; wait for a keyframe
		}
	}

	// Timestamp from a steady frame clock (not arrival wall-clock): evenly
	// spaced, strictly increasing 90 kHz stamps regardless of network jitter or
	// bursty delivery. One timestamp per access unit.
	cs.mu.Lock()
	ts := cs.randStart + uint32(cs.frameCount*uint64(cs.ticksPerFrame))
	cs.frameCount++
	stream, media, encH265, encH264 := cs.stream, cs.media, cs.encH265, cs.encH264
	cs.mu.Unlock()
	if stream == nil {
		return
	}

	var packets []*rtp.Packet
	var err error
	if encH265 != nil {
		packets, err = encH265.Encode(nalus)
	} else if encH264 != nil {
		packets, err = encH264.Encode(nalus)
	} else {
		return
	}
	if err != nil {
		return
	}
	for _, pkt := range packets {
		pkt.Timestamp = ts
		if werr := stream.WritePacketRTP(media, pkt); werr != nil {
			return
		}
	}
}

func (cs *camStream) collectParams(codec string, nalus [][]byte) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for _, n := range nalus {
		if len(n) == 0 {
			continue
		}
		if codec == "h265" {
			switch (n[0] >> 1) & 0x3F {
			case 32:
				cs.vps = cloneBytes(n)
			case 33:
				cs.sps = cloneBytes(n)
			case 34:
				cs.pps = cloneBytes(n)
			}
		} else if codec == "h264" {
			switch n[0] & 0x1F {
			case 7:
				cs.sps = cloneBytes(n)
			case 8:
				cs.pps = cloneBytes(n)
			}
		}
	}
}

// tryStart builds the ServerStream once parameter sets are available.
func (cs *camStream) tryStart(codec string, fps uint16) bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.started {
		return true
	}

	var media *description.Media
	switch codec {
	case "h265":
		if cs.vps == nil || cs.sps == nil || cs.pps == nil {
			return false
		}
		forma := &format.H265{PayloadTyp: 96, VPS: cs.vps, SPS: cs.sps, PPS: cs.pps}
		enc, err := forma.CreateEncoder()
		if err != nil {
			cs.logf("[%s] h265 encoder init failed: %v", cs.name, err)
			return false
		}
		cs.encH265 = enc
		media = &description.Media{Type: description.MediaTypeVideo, Formats: []format.Format{forma}}
	case "h264":
		if cs.sps == nil || cs.pps == nil {
			return false
		}
		forma := &format.H264{PayloadTyp: 96, PacketizationMode: 1, SPS: cs.sps, PPS: cs.pps}
		enc, err := forma.CreateEncoder()
		if err != nil {
			cs.logf("[%s] h264 encoder init failed: %v", cs.name, err)
			return false
		}
		cs.encH264 = enc
		media = &description.Media{Type: description.MediaTypeVideo, Formats: []format.Format{forma}}
	default:
		return false
	}

	rs, err := randUint32()
	if err != nil {
		return false
	}

	stream := &gortsplib.ServerStream{Server: cs.server, Desc: &description.Session{Medias: []*description.Media{media}}}
	if err := stream.Initialize(); err != nil {
		cs.logf("[%s] stream init failed: %v", cs.name, err)
		return false
	}

	f := fps
	if f < 1 || f > 60 {
		f = 15 // fallback if the camera doesn't report a sane rate
	}
	cs.ticksPerFrame = 90000 / uint32(f)

	cs.stream = stream
	cs.media = media
	cs.codec = codec
	cs.randStart = rs
	cs.started = true
	cs.logf("[%s] RTSP stream ready (%s, %d fps) -> /%s", cs.name, codec, f, cs.name)
	return true
}

// handler routes RTSP requests to the right camera stream.
type handler struct {
	server *gortsplib.Server
	cams   map[string]*camStream
}

func (h *handler) lookup(path string) *camStream {
	name := strings.Trim(path, "/")
	return h.cams[name]
}

func (h *handler) OnConnOpen(ctx *gortsplib.ServerHandlerOnConnOpenCtx) {}
func (h *handler) OnConnClose(ctx *gortsplib.ServerHandlerOnConnCloseCtx) {}
func (h *handler) OnSessionOpen(ctx *gortsplib.ServerHandlerOnSessionOpenCtx) {}
func (h *handler) OnSessionClose(ctx *gortsplib.ServerHandlerOnSessionCloseCtx) {}

func (h *handler) OnDescribe(ctx *gortsplib.ServerHandlerOnDescribeCtx) (*base.Response, *gortsplib.ServerStream, error) {
	cs := h.lookup(ctx.Path)
	if cs == nil {
		return &base.Response{StatusCode: base.StatusNotFound}, nil, nil
	}
	st := cs.getStream()
	if st == nil {
		// stream not ready yet (no keyframe/params): tell client to retry
		return &base.Response{StatusCode: base.StatusNotFound}, nil, nil
	}
	return &base.Response{StatusCode: base.StatusOK}, st, nil
}

func (h *handler) OnSetup(ctx *gortsplib.ServerHandlerOnSetupCtx) (*base.Response, *gortsplib.ServerStream, error) {
	cs := h.lookup(ctx.Path)
	if cs == nil {
		return &base.Response{StatusCode: base.StatusNotFound}, nil, nil
	}
	st := cs.getStream()
	if st == nil {
		return &base.Response{StatusCode: base.StatusNotFound}, nil, nil
	}
	return &base.Response{StatusCode: base.StatusOK}, st, nil
}

func (h *handler) OnPlay(ctx *gortsplib.ServerHandlerOnPlayCtx) (*base.Response, error) {
	return &base.Response{StatusCode: base.StatusOK}, nil
}

func main() {
	configPath := flag.String("config", "config.json", "path to config.json")
	flag.Parse()

	raw, err := os.ReadFile(*configPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8554"
	}
	if len(cfg.Cameras) == 0 {
		log.Fatalf("no cameras in config")
	}

	logf := func(f string, a ...any) { log.Printf(f, a...) }

	h := &handler{cams: make(map[string]*camStream)}
	server := &gortsplib.Server{
		Handler:     h,
		RTSPAddress: cfg.Listen,
	}
	h.server = server

	for i := range cfg.Cameras {
		cam := &cfg.Cameras[i]
		if cam.Name == "" {
			log.Fatalf("camera #%d has no name", i)
		}
		if _, dup := h.cams[cam.Name]; dup {
			log.Fatalf("duplicate camera name %q", cam.Name)
		}
		h.cams[cam.Name] = &camStream{name: cam.Name, server: server, logf: logf}
	}

	if err := server.Start(); err != nil {
		log.Fatalf("start RTSP server: %v", err)
	}
	defer server.Close()
	logf("v380bridge listening on %s (RTSP)", cfg.Listen)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := range cfg.Cameras {
		cam := &cfg.Cameras[i]
		cs := h.cams[cam.Name]
		logf("[%s] starting: %s:%d id=%d quality=%s -> rtsp://<this-host>%s/%s",
			cam.Name, cam.IP, cam.port(), cam.ID, cam.Quality, cfg.Listen, cam.Name)
		go cam.Run(ctx, cs, logf)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	logf("shutting down")
	cancel()
}

// --- helpers ---

func cloneBytes(b []byte) []byte {
	c := make([]byte, len(b))
	copy(c, b)
	return c
}

func randUint32() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), nil
}

