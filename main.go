package main

// v380bridge: re-serves V380 (Xiongmai) cameras as standard RTSP, decrypting
// the native stream through or splitting a stacked frame into RTSP channels.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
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
	Listen      string   `json:"listen"`
	FFmpeg      string   `json:"ffmpeg"`
	ControlPort int      `json:"control_port"`
	Cameras     []Camera `json:"cameras"`
}

// camStream holds a public RTSP endpoint. For passthrough it also packetizes
// the camera's native video once the codec parameters are known.
type camStream struct {
	name   string
	server *gortsplib.Server
	logf   func(string, ...any)

	mu        sync.RWMutex
	stream    *gortsplib.ServerStream
	publisher *gortsplib.ServerSession
	media     *description.Media
	encH265   *rtph265.Encoder
	encH264   *rtph264.Encoder

	videoParams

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
	cs.mu.Lock()
	cs.videoParams.collect(codec, nalus)
	started := cs.started
	cs.mu.Unlock()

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

type videoParams struct {
	vps, sps, pps []byte
}

func (p *videoParams) collect(codec string, nalus [][]byte) {
	for _, n := range nalus {
		if len(n) == 0 {
			continue
		}
		if codec == "h265" {
			switch (n[0] >> 1) & 0x3F {
			case 32:
				p.vps = cloneBytes(n)
			case 33:
				p.sps = cloneBytes(n)
			case 34:
				p.pps = cloneBytes(n)
			}
		} else if codec == "h264" {
			switch n[0] & 0x1F {
			case 7:
				p.sps = cloneBytes(n)
			case 8:
				p.pps = cloneBytes(n)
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

	f := videoFPS(fps)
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
	cams map[string]*camStream
}

func (h *handler) lookup(path string) *camStream {
	name := strings.Trim(path, "/")
	return h.cams[name]
}

func (h *handler) OnConnOpen(ctx *gortsplib.ServerHandlerOnConnOpenCtx)         {}
func (h *handler) OnConnClose(ctx *gortsplib.ServerHandlerOnConnCloseCtx)       {}
func (h *handler) OnSessionOpen(ctx *gortsplib.ServerHandlerOnSessionOpenCtx)   {}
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

func cameraStreams(cameras []Camera, server *gortsplib.Server, logf func(string, ...any)) (
	map[string]*camStream, [][]*camStream, error,
) {
	routes := make(map[string]*camStream)
	streams := make([][]*camStream, len(cameras))
	names := make(map[string]bool, len(cameras))
	for i, cam := range cameras {
		name := strings.Trim(cam.Name, "/")
		if name == "" {
			return nil, nil, fmt.Errorf("camera #%d has no name", i+1)
		}
		if names[name] {
			return nil, nil, fmt.Errorf("duplicate camera name %q", name)
		}
		names[name] = true
		count := 1
		if cam.Channels != nil {
			count = *cam.Channels
			if count < 1 || count > 3 {
				return nil, nil, fmt.Errorf("camera %q: channels must be between 1 and 3 (got %d)", name, count)
			}
		}
		for channel := 1; channel <= count; channel++ {
			path := name
			if count > 1 {
				path = fmt.Sprintf("%s/%d", name, channel)
			}
			if routes[path] != nil {
				return nil, nil, fmt.Errorf("duplicate RTSP path /%s", path)
			}
			stream := &camStream{name: path, server: server, logf: logf}
			routes[path] = stream
			streams[i] = append(streams[i], stream)
		}
	}
	return routes, streams, nil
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
	if cfg.ControlPort < 0 || cfg.ControlPort > 65535 {
		log.Fatalf("control_port must be between 0 and 65535")
	}

	logf := func(f string, a ...any) { log.Printf(f, a...) }

	server := &gortsplib.Server{RTSPAddress: cfg.Listen}
	routes, streams, err := cameraStreams(cfg.Cameras, server, logf)
	if err != nil {
		log.Fatal(err)
	}
	server.Handler = &handler{cams: routes}

	publisher := &splitPublisher{streams: make(map[string]*camStream)}
	publishPaths := make([][]string, len(streams))
	nativeCameras := 0
	for i, group := range streams {
		if len(group) == 1 {
			nativeCameras++
			continue
		}
		for _, stream := range group {
			path := fmt.Sprintf("%d", len(publisher.streams)+1)
			publisher.streams[path] = stream
			publishPaths[i] = append(publishPaths[i], "/"+path)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var ffmpeg string
	if len(publisher.streams) > 0 {
		ffmpeg, err = findFFmpeg(ctx, cfg.FFmpeg)
		if err != nil {
			if nativeCameras == 0 {
				log.Fatal(err)
			}
			logf("split cameras unavailable: %v", err)
		}
	}
	if err := server.Start(); err != nil {
		log.Fatalf("start RTSP server: %v", err)
	}
	defer server.Close()
	logf("v380bridge listening on %s (RTSP)", cfg.Listen)

	if cfg.ControlPort != 0 {
		controls := make(map[string]*cameraControl, len(cfg.Cameras))
		for i := range cfg.Cameras {
			cam := &cfg.Cameras[i]
			cam.control = &cameraControl{}
			controls[strings.Trim(cam.Name, "/")] = cam.control
		}
		controlServer, err := startControls(cfg.ControlPort, controls, logf)
		if err != nil {
			logf("camera controls unavailable: %v", err)
		} else {
			defer controlServer.Close()
		}
	}

	var publishURL string
	if ffmpeg != "" {
		var ingest *gortsplib.Server
		ingest, publishURL, err = publisher.start()
		if err != nil {
			if nativeCameras == 0 {
				log.Fatal(err)
			}
			logf("split cameras unavailable: %v", err)
		} else {
			defer ingest.Close()
		}
	}

	var workers sync.WaitGroup
	for i := range cfg.Cameras {
		cam := &cfg.Cameras[i]
		group := streams[i]
		if len(group) == 1 {
			workers.Go(func() { cam.Run(ctx, group[0], logf) })
			continue
		}
		if publishURL == "" {
			continue
		}
		var outputs []string
		for _, path := range publishPaths[i] {
			outputs = append(outputs, publishURL+path)
		}
		workers.Go(func() { cam.runSplit(ctx, ffmpeg, outputs, logf) })
	}

	<-ctx.Done()
	logf("shutting down")
	workers.Wait()
}

// --- helpers ---

func cloneBytes(b []byte) []byte {
	c := make([]byte, len(b))
	copy(c, b)
	return c
}

func videoFPS(fps uint16) uint16 {
	if fps < 1 || fps > 60 {
		return 15
	}
	return fps
}

func randUint32() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), nil
}
