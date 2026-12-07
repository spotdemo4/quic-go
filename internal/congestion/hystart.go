package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Constants from RFC 9406, Section 4.3.
const (
	hystartMinRTTThresh  = 4 * time.Millisecond
	hystartMaxRTTThresh  = 16 * time.Millisecond
	hystartMinRTTDivisor = 8
	hystartNRTTSample    = 8
	hystartCSSGrowthDiv  = 4
	hystartCSSRounds     = 5
)

// hystart implements HyStart++ (RFC 9406).
//
// A round ends when a packet sent after the round started is acknowledged.
// If the minimum RTT of a round exceeds that of the previous round by more
// than a threshold, slow start gives way to Conservative Slow Start (CSS),
// which grows the congestion window more slowly. If the RTT falls back below
// the RTT that triggered CSS, slow start resumes, since the increase was
// likely spurious, for example caused by a queue on the reverse path that
// drained. After hystartCSSRounds rounds of CSS, the sender enters
// congestion avoidance.
//
// The congestion window grows by the full number of acknowledged bytes per
// ACK (L = infinity in RFC 9406), since quic-go paces its packets.
type hystart struct {
	lastSent protocol.PacketNumber
	// The round ends when a packet larger than windowEnd is acknowledged.
	windowEnd    protocol.PacketNumber
	roundStarted bool

	// Zero means no RTT sample yet.
	lastRoundMinRTT    time.Duration
	currentRoundMinRTT time.Duration
	rttSampleCount     int

	inCSS bool
	// The round's minimum RTT that triggered CSS.
	cssBaselineMinRTT time.Duration
	// Completed rounds in CSS.
	cssRounds int
}

// OnPacketSent is called for every ack-eliciting packet sent.
func (h *hystart) OnPacketSent(pn protocol.PacketNumber) {
	h.lastSent = pn
}

// OnRTTSample is called for every new RTT sample taken in slow start.
func (h *hystart) OnRTTSample(rtt time.Duration) {
	if !h.roundStarted {
		h.startRound()
	}
	if h.currentRoundMinRTT == 0 || rtt < h.currentRoundMinRTT {
		h.currentRoundMinRTT = rtt
	}
	h.rttSampleCount++
	if h.rttSampleCount < hystartNRTTSample {
		return
	}
	if h.inCSS {
		if h.currentRoundMinRTT < h.cssBaselineMinRTT {
			// The RTT increase was spurious. Resume slow start.
			h.inCSS = false
			h.cssBaselineMinRTT = 0
			h.cssRounds = 0
		}
		return
	}
	if h.lastRoundMinRTT == 0 {
		return
	}
	thresh := min(max(h.lastRoundMinRTT/hystartMinRTTDivisor, hystartMinRTTThresh), hystartMaxRTTThresh)
	if h.currentRoundMinRTT >= h.lastRoundMinRTT+thresh {
		h.inCSS = true
		h.cssBaselineMinRTT = h.currentRoundMinRTT
	}
}

func (h *hystart) startRound() {
	h.windowEnd = h.lastSent
	h.roundStarted = true
	h.lastRoundMinRTT = h.currentRoundMinRTT
	h.currentRoundMinRTT = 0
	h.rttSampleCount = 0
}

// OnPacketAcked is called for every packet acknowledged in slow start,
// after OnRTTSample was called for the ACK frame.
// It returns true when CSS is complete, and the sender should enter
// congestion avoidance.
func (h *hystart) OnPacketAcked(pn protocol.PacketNumber) bool {
	if !h.roundStarted || pn <= h.windowEnd {
		return false
	}
	// The round ends. The next one starts with the next RTT sample.
	h.roundStarted = false
	if !h.inCSS {
		return false
	}
	h.cssRounds++
	return h.cssRounds >= hystartCSSRounds
}

// GrowthDivisor returns the divisor applied to the window increase in slow start.
func (h *hystart) GrowthDivisor() protocol.ByteCount {
	if h.inCSS {
		return hystartCSSGrowthDiv
	}
	return 1
}
