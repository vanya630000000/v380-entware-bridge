package main

import (
	"fmt"
	"net"
	"strings"

	"github.com/bluenviron/gortsplib/v4"
	"github.com/bluenviron/gortsplib/v4/pkg/base"
	"github.com/bluenviron/gortsplib/v4/pkg/description"
	"github.com/bluenviron/gortsplib/v4/pkg/format"
	"github.com/pion/rtp"
)

// splitPublisher receives FFmpeg's RTP on a separate loopback listener.
// The public RTSP server remains playback-only.
type splitPublisher struct {
	streams map[string]*camStream
}

func (p *splitPublisher) start() (*gortsplib.Server, string, error) {
	var address string
	server := &gortsplib.Server{
		Handler:     p,
		RTSPAddress: "127.0.0.1:0",
		Listen: func(network, addr string) (net.Listener, error) {
			listener, err := net.Listen(network, addr)
			if err == nil {
				address = listener.Addr().String()
			}
			return listener, err
		},
	}
	if err := server.Start(); err != nil {
		return nil, "", fmt.Errorf("start local RTSP ingest: %w", err)
	}
	return server, "rtsp://" + address, nil
}

func (p *splitPublisher) OnAnnounce(ctx *gortsplib.ServerHandlerOnAnnounceCtx) (*base.Response, error) {
	if p.streams[strings.Trim(ctx.Path, "/")] == nil {
		return &base.Response{StatusCode: base.StatusNotFound}, nil
	}
	medias := ctx.Description.Medias
	if len(medias) != 1 || medias[0].Type != description.MediaTypeVideo || len(medias[0].Formats) != 1 {
		return &base.Response{StatusCode: base.StatusBadRequest}, nil
	}
	if _, ok := medias[0].Formats[0].(*format.H264); !ok {
		return &base.Response{StatusCode: base.StatusBadRequest}, nil
	}
	return &base.Response{StatusCode: base.StatusOK}, nil
}

func (p *splitPublisher) OnSetup(ctx *gortsplib.ServerHandlerOnSetupCtx) (*base.Response, *gortsplib.ServerStream, error) {
	if ctx.Session.State() != gortsplib.ServerSessionStatePreRecord {
		return &base.Response{StatusCode: base.StatusNotFound}, nil, nil
	}
	return &base.Response{StatusCode: base.StatusOK}, nil, nil
}

func (p *splitPublisher) OnRecord(ctx *gortsplib.ServerHandlerOnRecordCtx) (*base.Response, error) {
	cs := p.streams[strings.Trim(ctx.Path, "/")]
	if cs == nil {
		return &base.Response{StatusCode: base.StatusNotFound}, nil
	}
	stream := &gortsplib.ServerStream{Server: cs.server, Desc: ctx.Session.AnnouncedDescription()}
	if err := stream.Initialize(); err != nil {
		return &base.Response{StatusCode: base.StatusInternalServerError}, err
	}
	ctx.Session.OnPacketRTPAny(func(media *description.Media, _ format.Format, packet *rtp.Packet) {
		stream.WritePacketRTP(media, packet)
	})

	cs.mu.Lock()
	previous, previousPublisher := cs.stream, cs.publisher
	cs.stream, cs.publisher = stream, ctx.Session
	cs.mu.Unlock()
	if previous != nil {
		previous.Close()
		previousPublisher.Close()
	}
	cs.logf("[%s] RTSP stream ready (h264) -> /%s", cs.name, cs.name)
	return &base.Response{StatusCode: base.StatusOK}, nil
}

func (p *splitPublisher) OnSessionClose(ctx *gortsplib.ServerHandlerOnSessionCloseCtx) {
	for _, cs := range p.streams {
		cs.mu.Lock()
		if cs.publisher != ctx.Session {
			cs.mu.Unlock()
			continue
		}
		stream := cs.stream
		cs.stream, cs.publisher = nil, nil
		cs.mu.Unlock()
		stream.Close()
		return
	}
}
