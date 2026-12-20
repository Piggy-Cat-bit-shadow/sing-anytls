package anytls

import (
	std_bufio "bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

func r22ReadLoopSession(input []byte) (*session, *bytes.Reader) {
	source := bytes.NewReader(input)
	conn := &r22CountingConn{}
	parent := &session{
		conn:             conn,
		reader:           std_bufio.NewReaderSize(source, sessionReadBufferSize),
		logger:           logger.NOP(),
		writeAccess:      make(chan struct{}, 1),
		streams:          make(map[uint32]*stream),
		done:             make(chan struct{}),
		isClient:         true,
		peerVersionReady: make(chan struct{}),
	}
	return parent, source
}

func r22Frame(cmd byte, streamID uint32, payload []byte) []byte {
	frame := make([]byte, frameOverhead+len(payload))
	frame[0] = cmd
	binary.BigEndian.PutUint32(frame[1:5], streamID)
	binary.BigEndian.PutUint16(frame[5:7], uint16(len(payload)))
	copy(frame[frameOverhead:], payload)
	return frame
}

// Walk every command byte through short-header, short-body, zero-length and
// full-width frame boundaries. A malformed/truncated frame must return an
// error without a panic, an allocation-driven OOM, or a silent extra read.
func TestR22MalformedAndTruncatedFrameMatrix(t *testing.T) {
	var cases int
	for command := 0; command < 256; command++ {
		for cut := 0; cut < frameOverhead; cut++ {
			input := make([]byte, cut)
			if cut > 0 {
				input[0] = byte(command)
			}
			parent, source := r22ReadLoopSession(input)
			err := parent.readLoop()
			require.Error(t, err, "command %d short header cut %d", command, cut)
			require.Zero(t, source.Len(), "command %d short header cut %d left unread input", command, cut)
			cases++
		}

		zero := r22Frame(byte(command), 0x01020304, nil)
		parent, source := r22ReadLoopSession(zero)
		require.ErrorIs(t, parent.readLoop(), io.EOF, "command %d zero body", command)
		require.Zero(t, source.Len(), "command %d zero-length header was not fully consumed", command)
		cases++

		for _, claimed := range []int{1, 2, 7, 255, 65535} {
			have := []int{0, min(claimed-1, 3)}
			for _, bodyBytes := range have {
				input := r22Frame(byte(command), 0x01020304, make([]byte, bodyBytes))
				// r22Frame encoded the shorter slice's length; overwrite it with
				// the claimed body length and leave the body truncated.
				binary.BigEndian.PutUint16(input[5:7], uint16(claimed))
				parent, source := r22ReadLoopSession(input)
				err := parent.readLoop()
				require.Error(t, err, "command %d claimed %d body bytes, present %d", command, claimed, bodyBytes)
				require.Zero(t, source.Len(), "command %d claimed %d body bytes did not consume available input", command, claimed)
				cases++
			}
		}
	}
	t.Logf("R22_MALFORMED_MATRIX cases=%d", cases)
}

func TestR22GiantFramesCrossCommandSetAt65535(t *testing.T) {
	payload := bytes.Repeat([]byte{0xA5}, maxFrameSize)
	var cases int
	for command := 0; command < 256; command++ {
		parent, source := r22ReadLoopSession(r22Frame(byte(command), 0xfffffff0, payload))
		err := parent.readLoop()
		require.Error(t, err, "command %d giant frame", command)
		require.Zero(t, source.Len(), "command %d max body did not consume exactly through EOF", command)
		cases++
	}

	// The giant body is delivered intact when it is addressed to a live stream,
	// rather than merely discarded as an unknown stream.
	parent, source := r22ReadLoopSession(r22Frame(commandPSH, 1, payload))
	target := newStream(1, parent)
	target.handshakeDone.Store(true)
	parent.streams[1] = target
	require.ErrorIs(t, parent.readLoop(), io.EOF)
	require.Zero(t, source.Len())
	require.NotNil(t, target.readPending)
	require.Equal(t, maxFrameSize, target.readPending.Len())
	require.Equal(t, byte(0xA5), target.readPending.Bytes()[0])
	require.Equal(t, byte(0xA5), target.readPending.Bytes()[maxFrameSize-1])
	target.discardRead(net.ErrClosed)
	t.Logf("R22_GIANT_FRAME_MATRIX commands=256 payload_per_case=%d delivered_exact=%d", maxFrameSize, maxFrameSize)
}

func TestR22RandomFuzzReadLoopTerminatesWithoutPanic(t *testing.T) {
	rng := rand.New(rand.NewSource(22))
	const iterations = 512
	bytesTotal := 0
	for iteration := 0; iteration < iterations; iteration++ {
		data := make([]byte, rng.Intn(1024))
		_, _ = rng.Read(data)
		parent, source := r22ReadLoopSession(data)
		require.Error(t, parent.readLoop(), "iteration %d", iteration)
		require.Zero(t, source.Len(), "iteration %d", iteration)
		bytesTotal += len(data)
	}
	t.Logf("R22_RANDOM_READLOOP iterations=%d bytes=%d", iterations, bytesTotal)
}

// Setting the deadline after Write is already parked inside conn.Write must
// still unblock the pending write (net.Conn deadline applies to pending I/O).
func TestR22WriteDeadlineSetAfterWriteBlocks(t *testing.T) {
	parent, opened, peer := newHalfCloseStateFixture(t)
	result := make(chan error, 1)
	go func() {
		_, err := opened.Write([]byte("active-write-deadline"))
		result <- err
	}()
	require.Eventually(t, func() bool {
		parent.writeDeadlineAccess.Lock()
		defer parent.writeDeadlineAccess.Unlock()
		return parent.activeDataWrite == opened
	}, 2*time.Second, time.Millisecond, "the write never became the active socket writer")

	require.NoError(t, opened.SetWriteDeadline(time.Now().Add(120*time.Millisecond)))
	select {
	case err := <-result:
		require.Error(t, err)
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		require.True(t, netErr.Timeout(), "active write returned %v, want timeout", err)
	case <-time.After(600 * time.Millisecond):
		_ = peer.Close()
		t.Fatal("SetWriteDeadline did not update the socket deadline of an already blocked data write")
	}
}

// A data writer with no deadline may hold session.writeAccess indefinitely.
// A control frame must still bound its wait for that lock with
// controlFrameWriteTimeout and tear the session down, waking the data writer.
func TestR22ControlFrameLockDeadlineBehindBlockedDataWriter(t *testing.T) {
	parent, opened, _ := newHalfCloseStateFixture(t)
	writerDone := make(chan error, 1)
	go func() {
		_, err := opened.Write([]byte("data-writer-without-deadline"))
		writerDone <- err
	}()
	require.Eventually(t, func() bool {
		parent.writeDeadlineAccess.Lock()
		defer parent.writeDeadlineAccess.Unlock()
		return parent.activeDataWrite == opened
	}, 2*time.Second, time.Millisecond, "the data writer never became active")

	start := time.Now()
	controlDone := make(chan error, 1)
	go func() {
		controlDone <- parent.writeFrame(commandHeartResponse, 0, nil)
	}()
	select {
	case err := <-controlDone:
		elapsed := time.Since(start)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.GreaterOrEqual(t, elapsed, controlFrameWriteTimeout-100*time.Millisecond)
		require.Less(t, elapsed, controlFrameWriteTimeout+2*time.Second)
		require.True(t, parent.IsClosed(), "control-frame lock timeout did not close the session")
		t.Logf("R22_CONTROL_LOCK_DEADLINE waited=%s error=%v session_closed=true", elapsed, err)
	case <-time.After(controlFrameWriteTimeout + 3*time.Second):
		t.Fatal("control frame stayed blocked behind an undeadlined data writer")
	}
	select {
	case <-writerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("session close after control-frame lock timeout did not release the data writer")
	}
}

// Repeated Reset racing cancellation/retry/success must leave no pending
// generation, no orphan session, and a zero waiter gauge after the storm.
func TestR22ResetStormLateCreationsSettle(t *testing.T) {
	var dials atomic.Int32
	client, err := NewClient(ClientOptions{
		Password: "round22-reset",
		DialOut: func(ctx context.Context) (net.Conn, error) {
			call := dials.Add(1)
			if call%4 == 0 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			select {
			case <-time.After(time.Duration(call%3) * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return newPipeConn()
		},
		IdleSessionTimeout: time.Minute,
	})
	require.NoError(t, err)
	defer client.Close()

	const callers = 96
	var wait sync.WaitGroup
	wait.Add(callers)
	for index := 0; index < callers; index++ {
		go func() {
			defer wait.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
			defer cancel()
			conn, dialErr := client.DialContext(ctx, r21Destination())
			if conn != nil {
				_ = conn.Close()
			}
			_ = dialErr
		}()
	}
	stormDone := make(chan struct{})
	go func() {
		defer close(stormDone)
		for iteration := 0; iteration < 160; iteration++ {
			client.Reset()
			runtime.Gosched()
			if iteration%8 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	wait.Wait()
	<-stormDone

	client.Reset()
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return client.pending == nil && len(client.sessions) == 0 && client.idleSessions.Len() == 0 && client.PendingCreationWaiters() == 0
	}, 5*time.Second, time.Millisecond, "Reset storm left a late session or waiter behind")
	require.NoError(t, client.Close())
	client.access.Lock()
	defer client.access.Unlock()
	require.Nil(t, client.pending)
	require.Zero(t, len(client.sessions))
	require.Zero(t, client.idleSessions.Len())
	t.Logf("R22_RESET_STORM callers=%d resets=161 dials=%d final_sessions=0 final_pending_waiters=0", callers, dials.Load())
}

func TestR22IdleTimerExpiresSessionAndKeepIdleFalseReclaims(t *testing.T) {
	client, err := NewClient(ClientOptions{
		Password:       "round22-idle",
		DialOut:        func(context.Context) (net.Conn, error) { return newPipeConn() },
		MinIdleSession: 0,
	})
	require.NoError(t, err)
	defer client.Close()
	client.idleCheckInterval = 20 * time.Millisecond
	client.idleTimeout = 20 * time.Millisecond

	conn, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return len(client.sessions) == 1 && client.idleSessions.Len() == 1 && client.idleTimer != nil
	}, time.Second, time.Millisecond, "released stream did not arm the idle timer")
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return len(client.sessions) == 0 && client.idleSessions.Len() == 0
	}, 2*time.Second, time.Millisecond, "idle timeout did not evict the idle session")

	client.SetKeepIdleConnections(false)
	conn, err = client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return len(client.sessions) == 0 && client.idleSessions.Len() == 0
	}, time.Second, time.Millisecond, "keep_idle=false left the zero-stream session in the pool")
	t.Logf("R22_IDLE_TIMEOUT check=20ms timeout=20ms evicted_sessions=1 keep_idle_false_remaining=0")
}

func TestR22OpenWatchdogFiresAndClosesAStalledSession(t *testing.T) {
	parent, _, _ := newHalfCloseStateFixture(t)
	parent.isClient = true
	parent.peerVersion.Store(halfCloseVersion)
	start := time.Now()
	parent.armOpenTimeout(2)
	require.True(t, parent.openTimeoutArmed.Load())
	select {
	case <-parent.done:
		elapsed := time.Since(start)
		require.GreaterOrEqual(t, elapsed, 2*time.Second)
		require.Less(t, elapsed, 5*time.Second)
		t.Logf("R22_OPEN_WATCHDOG armed_for=%s fired_at=%s closed=true", streamOpenTimeout, elapsed)
	case <-time.After(5 * time.Second):
		t.Fatal("stream-open watchdog did not close the session")
	}
}
