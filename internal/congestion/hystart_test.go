package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

// hystartRounds drives HyStart++ through rounds.
type hystartRounds struct {
	h      hystart
	nextPN protocol.PacketNumber
}

// round runs a round with the given RTT samples, sending a packet for each.
// The round ends when the first packet sent in it is acknowledged.
// It returns whether HyStart++ asked to enter congestion avoidance.
func (r *hystartRounds) round(rtts ...time.Duration) bool {
	if r.nextPN == 0 {
		r.nextPN = 1
	}
	first := r.nextPN
	for _, rtt := range rtts {
		r.h.OnRTTSample(rtt)
		r.h.OnPacketSent(r.nextPN)
		r.nextPN++
	}
	return r.h.OnPacketAcked(first)
}

func repeatRTT(rtt time.Duration, n int) []time.Duration {
	rtts := make([]time.Duration, n)
	for i := range rtts {
		rtts[i] = rtt
	}
	return rtts
}

func TestHyStartConstantRTT(t *testing.T) {
	var r hystartRounds
	for range 20 {
		require.False(t, r.round(repeatRTT(60*time.Millisecond, 10)...))
		require.False(t, r.h.inCSS)
		require.Equal(t, protocol.ByteCount(1), r.h.GrowthDivisor())
	}
}

func TestHyStartEnterCSS(t *testing.T) {
	var r hystartRounds
	require.False(t, r.round(repeatRTT(60*time.Millisecond, 10)...))
	// The threshold is 60ms / 8 = 7.5ms.
	require.False(t, r.round(repeatRTT(67*time.Millisecond, 10)...))
	require.False(t, r.h.inCSS)
	// Each round is compared to the previous one: 67ms / 8 = 8.375ms, then 75ms / 8 = 9.375ms.
	require.False(t, r.round(repeatRTT(75*time.Millisecond, 10)...))
	require.False(t, r.h.inCSS)
	require.False(t, r.round(repeatRTT(85*time.Millisecond, 10)...))
	require.True(t, r.h.inCSS)
	require.Equal(t, 85*time.Millisecond, r.h.cssBaselineMinRTT)
	require.Equal(t, protocol.ByteCount(hystartCSSGrowthDiv), r.h.GrowthDivisor())
}

func TestHyStartUsesRoundMinimum(t *testing.T) {
	var r hystartRounds
	require.False(t, r.round(repeatRTT(60*time.Millisecond, 10)...))
	// one low sample keeps the round's minimum below the threshold
	rtts := repeatRTT(100*time.Millisecond, 10)
	rtts[5] = 61 * time.Millisecond
	require.False(t, r.round(rtts...))
	require.False(t, r.h.inCSS)
}

func TestHyStartRequiresSamples(t *testing.T) {
	var r hystartRounds
	require.False(t, r.round(repeatRTT(60*time.Millisecond, 10)...))
	for range hystartNRTTSample - 1 {
		r.h.OnRTTSample(100 * time.Millisecond)
		require.False(t, r.h.inCSS)
	}
	r.h.OnRTTSample(100 * time.Millisecond)
	require.True(t, r.h.inCSS)
}

func TestHyStartThresholdClamping(t *testing.T) {
	t.Run("minimum", func(t *testing.T) {
		var r hystartRounds
		// 10ms / 8 is below the 4ms minimum
		require.False(t, r.round(repeatRTT(10*time.Millisecond, 10)...))
		r.round(repeatRTT(13*time.Millisecond, 10)...)
		require.False(t, r.h.inCSS)
		r.round(repeatRTT(17*time.Millisecond, 10)...)
		require.True(t, r.h.inCSS)
	})

	t.Run("maximum", func(t *testing.T) {
		var r hystartRounds
		// 400ms / 8 is above the 16ms maximum
		require.False(t, r.round(repeatRTT(400*time.Millisecond, 10)...))
		r.round(repeatRTT(415*time.Millisecond, 10)...)
		require.False(t, r.h.inCSS)
		r.round(repeatRTT(431*time.Millisecond, 10)...)
		require.True(t, r.h.inCSS)
	})
}

func TestHyStartExitAfterCSSRounds(t *testing.T) {
	var r hystartRounds
	require.False(t, r.round(repeatRTT(60*time.Millisecond, 10)...))
	require.False(t, r.round(repeatRTT(80*time.Millisecond, 10)...))
	require.True(t, r.h.inCSS)
	// The round that entered CSS counts as the first CSS round.
	for range hystartCSSRounds - 2 {
		require.False(t, r.round(repeatRTT(80*time.Millisecond, 10)...))
		require.True(t, r.h.inCSS)
	}
	require.True(t, r.round(repeatRTT(80*time.Millisecond, 10)...))
}

func TestHyStartResumeSlowStart(t *testing.T) {
	var r hystartRounds
	require.False(t, r.round(repeatRTT(60*time.Millisecond, 10)...))
	require.False(t, r.round(repeatRTT(80*time.Millisecond, 10)...))
	require.True(t, r.h.inCSS)
	require.False(t, r.round(repeatRTT(80*time.Millisecond, 10)...))
	// the RTT falls below the baseline: the increase was spurious
	require.False(t, r.round(repeatRTT(70*time.Millisecond, 10)...))
	require.False(t, r.h.inCSS)
	require.Equal(t, protocol.ByteCount(1), r.h.GrowthDivisor())
	// CSS starts over if the RTT rises again
	require.False(t, r.round(repeatRTT(90*time.Millisecond, 10)...))
	require.True(t, r.h.inCSS)
	for range hystartCSSRounds - 2 {
		require.False(t, r.round(repeatRTT(90*time.Millisecond, 10)...))
	}
	require.True(t, r.round(repeatRTT(90*time.Millisecond, 10)...))
}

func TestHyStartRoundEnd(t *testing.T) {
	var h hystart
	for pn := range protocol.PacketNumber(5) {
		h.OnPacketSent(pn)
	}
	h.OnRTTSample(time.Millisecond)
	require.True(t, h.roundStarted)
	require.Equal(t, protocol.PacketNumber(4), h.windowEnd)
	// packets sent after the round started don't move its end
	h.OnPacketSent(5)
	for pn := range protocol.PacketNumber(5) {
		h.OnPacketAcked(pn)
		require.True(t, h.roundStarted)
	}
	h.OnPacketAcked(5)
	require.False(t, h.roundStarted)
	// the next RTT sample starts the next round
	h.OnRTTSample(time.Millisecond)
	require.True(t, h.roundStarted)
	require.Equal(t, protocol.PacketNumber(5), h.windowEnd)
}
