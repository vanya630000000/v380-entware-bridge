package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func findFFmpeg(ctx context.Context, configuredPath string) (string, error) {
	path := configuredPath
	if path == "" {
		path = "ffmpeg"
	}
	bin, err := exec.LookPath(path)
	if err != nil && configuredPath == "" {
		bin, err = exec.LookPath("/opt/bin/ffmpeg")
	}
	if err != nil {
		return "", fmt.Errorf("channels > 1 requires FFmpeg with libx264 (set ffmpeg in config): %w", err)
	}

	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(checkCtx, bin, "-hide_banner", "-encoders").Output()
	if err != nil {
		return "", fmt.Errorf("check FFmpeg encoders: %w", err)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[1] == "libx264" {
			return bin, nil
		}
	}
	return "", fmt.Errorf("FFmpeg at %s has no libx264 encoder", bin)
}

func splitArguments(input string, fps uint16, outputs []string) []string {
	n := len(outputs)
	var graph strings.Builder
	fmt.Fprintf(&graph, "[0:v]split=%d", n)
	for i := range outputs {
		fmt.Fprintf(&graph, "[in%d]", i)
	}
	for i := range outputs {
		// Adjacent crop boundaries cover all rows, even if the height
		// isn't divisible by n. H.264 4:2:0 needs even dimensions.
		fmt.Fprintf(&graph, ";[in%d]crop=w=iw:h=trunc(%d*ih/%d)-trunc(%d*ih/%d):x=0:y=trunc(%d*ih/%d):exact=1,"+
			"pad=w=ceil(iw/2)*2:h=ceil(ih/2)*2:x=0:y=0[out%d]", i, i+1, n, i, n, i, n, i)
	}

	args := []string{
		"-hide_banner", "-loglevel", "warning", "-nostdin",
		"-f", input, "-framerate", strconv.Itoa(int(fps)), "-threads", "2",
		"-probesize", "65536", "-analyzeduration", "500000", "-i", "pipe:0",
		"-filter_complex_threads", "1", "-filter_complex", graph.String(),
	}
	for i, url := range outputs {
		args = append(args,
			"-map", fmt.Sprintf("[out%d]", i),
			"-c:v", "libx264", "-threads", "1", "-preset", "ultrafast", "-tune", "zerolatency",
			"-pix_fmt", "yuv420p", "-g", strconv.Itoa(2*int(fps)), "-x264-params", "repeat-headers=1",
			"-f", "rtsp", "-rtsp_transport", "tcp", "-pkt_size", "1200", url,
		)
	}
	return args
}

// splitSink owns one FFmpeg process for a camera session. It feeds a single
// decoder and FFmpeg publishes each crop to the loopback RTSP server.
type splitSink struct {
	ctx     context.Context
	cancel  context.CancelCauseFunc
	ffmpeg  string
	outputs []string
	stdin   io.WriteCloser
	done    chan struct{}
	frame   []byte
	h264    videoParams
	h265    videoParams
}

func (s *splitSink) start(codec string, fps uint16) error {
	input := codec
	if codec == "h265" {
		input = "hevc"
	}
	cmd := exec.CommandContext(s.ctx, s.ffmpeg, splitArguments(input, videoFPS(fps), s.outputs)...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		return err
	}
	s.stdin = stdin
	s.done = make(chan struct{})
	go func() {
		defer close(s.done)
		if err := cmd.Wait(); err != nil {
			s.cancel(fmt.Errorf("FFmpeg exited: %w", err))
		} else {
			s.cancel(fmt.Errorf("FFmpeg exited unexpectedly"))
		}
	}()
	return nil
}

func (s *splitSink) PushAU(codec string, nalus [][]byte, keyframe bool, fps uint16) {
	if s.ctx.Err() != nil {
		return
	}
	s.frame = s.frame[:0]
	if s.stdin == nil {
		params := &s.h264
		if codec == "h265" {
			params = &s.h265
		}
		if !keyframe {
			params.collect(codec, nalus)
			return
		}
		if err := s.start(codec, fps); err != nil {
			s.cancel(fmt.Errorf("start FFmpeg: %w", err))
			return
		}
		// Some cameras send parameter sets in a separate access unit
		// before the first picture.
		for _, nalu := range [][]byte{params.vps, params.sps, params.pps} {
			if len(nalu) > 0 {
				s.appendNALU(nalu)
			}
		}
		s.h264, s.h265 = videoParams{}, videoParams{}
	}

	for _, nalu := range nalus {
		s.appendNALU(nalu)
	}
	// FFmpeg backpressure reaches the camera through the pipe. Restart a
	// stalled session instead of keeping a queue or losing arbitrary frames.
	timer := time.AfterFunc(5*time.Second, func() {
		s.cancel(fmt.Errorf("FFmpeg input blocked for 5 seconds"))
	})
	_, err := s.stdin.Write(s.frame)
	timer.Stop()
	if err != nil {
		s.cancel(fmt.Errorf("write to FFmpeg: %w", err))
	}
}

func (s *splitSink) appendNALU(nalu []byte) {
	s.frame = append(s.frame, 0, 0, 0, 1)
	s.frame = append(s.frame, nalu...)
}

func (c *Camera) runSplit(ctx context.Context, ffmpeg string, outputs []string, logf func(string, ...any)) {
	c.reconnect(ctx, logf, func(parent context.Context) error {
		ctx, cancel := context.WithCancelCause(parent)
		sink := &splitSink{ctx: ctx, cancel: cancel, ffmpeg: ffmpeg, outputs: outputs}
		defer func() {
			cancel(nil)
			if sink.done != nil {
				<-sink.done
			}
		}()
		err := (&client{cam: c, sink: sink, log: logf}).session(ctx)
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		return err
	})
}
