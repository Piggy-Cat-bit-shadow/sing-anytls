package anytls

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

type stream struct {
	id          uint32
	session     *session
	destination M.Socksaddr

	readerAccess    sync.Mutex
	readAccess      sync.Mutex
	readPending     *buf.Buffer
	readCache       *buf.Buffer
	readSignal      chan struct{}
	readSpace       chan struct{}
	readEnd         bool
	readErr         error
	readWaitOptions common.TypedValue[N.ReadWaitOptions]

	readDeadline      pipe.Deadline
	readDeadlineValue time.Time
	writeDeadline     pipe.Deadline
	// writeDeadlineValue/readDeadlineValue are the absolute forms, guarded by
	// session.deadlineAccess. The pipe.Deadline wakes a caller waiting for
	// writeAccess; the matching value is applied to the socket write deadline
	// for that operation only (data write, or Read-initiated lazy handshake).
	writeDeadlineValue time.Time

	writeAccess     sync.Mutex
	writeShutdown   atomic.Bool
	forceCloseWrite atomic.Bool
	peerFin         atomic.Bool
	handshakeAccess sync.Mutex
	handshakeDone   atomic.Bool

	reportOnce sync.Once
	closeOnce  sync.Once
	closeErr   error
	done       chan struct{}
}

type streamDeadlineKind uint8

const (
	streamDeadlineWrite streamDeadlineKind = iota
	streamDeadlineRead
)

func newStream(id uint32, parent *session) *stream {
	created := &stream{
		id:         id,
		session:    parent,
		readSignal: make(chan struct{}, 1),
		readSpace:  make(chan struct{}, 1),
		done:       make(chan struct{}),
	}
	created.readDeadline = pipe.MakeDeadline()
	created.writeDeadline = pipe.MakeDeadline()
	return created
}

func (s *stream) push(buffer *buf.Buffer) {
	for {
		s.readAccess.Lock()
		if s.readEnd {
			s.readAccess.Unlock()
			buffer.Release()
			return
		}
		if s.readPending == nil {
			s.readPending = buffer
			s.readAccess.Unlock()
			select {
			case s.readSignal <- struct{}{}:
			default:
			}
			return
		}
		s.readAccess.Unlock()
		select {
		case <-s.readSpace:
		case <-s.done:
			buffer.Release()
			return
		}
	}
}

func (s *stream) waitReadLocked() (*buf.Buffer, error) {
	for {
		if s.readPending != nil {
			buffer := s.readPending
			s.readPending = nil
			select {
			case s.readSpace <- struct{}{}:
			default:
			}
			return buffer, nil
		}
		if s.readEnd {
			select {
			case s.readSignal <- struct{}{}:
			default:
			}
			return nil, s.readErr
		}
		s.readAccess.Unlock()
		select {
		case <-s.readSignal:
			s.readAccess.Lock()
		case <-s.readDeadline.Wait():
			s.readAccess.Lock()
			return nil, os.ErrDeadlineExceeded
		}
	}
}

func (s *stream) endRead(err error) {
	s.readAccess.Lock()
	if !s.readEnd {
		s.readEnd = true
		s.readErr = err
	}
	s.readAccess.Unlock()
	select {
	case s.readSignal <- struct{}{}:
	default:
	}
}

func (s *stream) discardRead(err error) {
	s.readAccess.Lock()
	if !s.readEnd {
		s.readEnd = true
		s.readErr = err
	}
	pending := s.readPending
	cache := s.readCache
	s.readPending = nil
	s.readCache = nil
	s.readAccess.Unlock()
	if pending != nil {
		pending.Release()
	}
	if cache != nil {
		cache.Release()
	}
	select {
	case s.readSignal <- struct{}{}:
	default:
	}
}

func (s *stream) handshake(limit *pipe.Deadline, kind streamDeadlineKind) error {
	if s.handshakeDone.Load() {
		return nil
	}
	s.handshakeAccess.Lock()
	defer s.handshakeAccess.Unlock()
	return s.writeRequestLocked(limit, kind)
}

func (s *stream) writeRequestLocked(limit *pipe.Deadline, kind streamDeadlineKind) error {
	if s.handshakeDone.Load() {
		return nil
	}
	select {
	case <-s.done:
		return s.closeErr
	default:
	}
	addressLen := M.SocksaddrSerializer.AddrPortLen(s.destination)
	request := buf.NewSize(s.session.pendingLen + frameOverhead*2 + addressLen)
	request.Resize(s.session.pendingLen, 0)
	putFrameHeader(request.Extend(frameOverhead), commandSYN, s.id, 0)
	putFrameHeader(request.Extend(frameOverhead), commandPSH, s.id, addressLen)
	err := M.SocksaddrSerializer.WriteAddrPort(request, s.destination)
	if err != nil {
		request.Release()
		return err
	}
	err = s.session.writeRequest(s, request, limit, kind)
	if err != nil {
		return err
	}
	s.handshakeDone.Store(true)
	return nil
}

func (s *stream) checkWrite() error {
	select {
	case <-s.done:
		return s.closeErr
	case <-s.writeDeadline.Wait():
		return os.ErrDeadlineExceeded
	default:
		return nil
	}
}

func (s *stream) takeReadLocked() (*buf.Buffer, error) {
	for {
		buffer := s.readCache
		s.readCache = nil
		if buffer == nil {
			var err error
			buffer, err = s.waitReadLocked()
			if err != nil {
				return nil, err
			}
		}
		if !buffer.IsEmpty() {
			return buffer, nil
		}
		buffer.Release()
	}
}

func (s *stream) keepReadLocked(buffer *buf.Buffer) {
	if buffer.IsEmpty() {
		buffer.Release()
		return
	}
	s.readCache = buffer
}

func (s *stream) Read(p []byte) (int, error) {
	err := s.handshake(&s.readDeadline, streamDeadlineRead)
	if err != nil {
		return 0, err
	}
	s.readerAccess.Lock()
	defer s.readerAccess.Unlock()
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	buffer, err := s.takeReadLocked()
	if err != nil {
		return 0, err
	}
	n := copy(p, buffer.Bytes())
	buffer.Advance(n)
	s.keepReadLocked(buffer)
	return n, nil
}

func (s *stream) ReadBuffer(buffer *buf.Buffer) error {
	err := s.handshake(&s.readDeadline, streamDeadlineRead)
	if err != nil {
		return err
	}
	s.readerAccess.Lock()
	defer s.readerAccess.Unlock()
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	cache, err := s.takeReadLocked()
	if err != nil {
		return err
	}
	n, err := buffer.Write(cache.Bytes())
	cache.Advance(n)
	s.keepReadLocked(cache)
	return err
}

func (s *stream) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	s.readWaitOptions.Store(options)
	return false
}

func (s *stream) WaitReadBuffer() (*buf.Buffer, error) {
	err := s.handshake(&s.readDeadline, streamDeadlineRead)
	if err != nil {
		return nil, err
	}
	s.readerAccess.Lock()
	defer s.readerAccess.Unlock()
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	buffer, err := s.takeReadLocked()
	if err != nil {
		return nil, err
	}
	return s.readWaitOptions.Load().Copy(buffer), nil
}

func (s *stream) Write(p []byte) (int, error) {
	err := s.checkWrite()
	if err != nil {
		return 0, err
	}
	err = s.handshake(&s.writeDeadline, streamDeadlineWrite)
	if err != nil {
		return 0, err
	}
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	if s.writeShutdown.Load() {
		// The FIN is the last frame this stream puts on the wire.
		return 0, net.ErrClosed
	}
	return s.session.writeData(s, p)
}

func (s *stream) WriteBuffer(buffer *buf.Buffer) error {
	err := s.checkWrite()
	if err != nil {
		buffer.Release()
		return err
	}
	err = s.handshake(&s.writeDeadline, streamDeadlineWrite)
	if err != nil {
		buffer.Release()
		return err
	}
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	if s.writeShutdown.Load() {
		buffer.Release()
		return net.ErrClosed
	}
	return s.writeBufferLocked(buffer)
}

func (s *stream) writeBufferLocked(buffer *buf.Buffer) error {
	dataLen := buffer.Len()
	if dataLen == 0 {
		buffer.Release()
		return nil
	}
	if dataLen > maxFrameSize || buffer.Start() < frameOverhead {
		defer buffer.Release()
		return common.Error(s.session.writeData(s, buffer.Bytes()))
	}
	putFrameHeader(buffer.ExtendHeader(frameOverhead), commandPSH, s.id, dataLen)
	return s.session.write(s, buffer, &s.writeDeadline)
}

// CloseWrite shuts the writing direction down and keeps the reading direction open,
// which is what a proxied TCP connection needs when its upload copy reaches EOF while
// the peer's response is still on the way.
//
// The FIN already exists in the protocol as the end-of-stream mark, so no new frame or
// field is introduced. A peer that advertised halfCloseVersion reads the first FIN as
// "this side sends no more data" and a repeated FIN as "this stream is finished here";
// the capability is negotiated in the existing settings frame. A legacy peer removes the
// whole stream on FIN and never answers one, so keeping the read side open against it
// would park that side forever: for a legacy peer CloseWrite degrades to the previous
// behaviour, a full close.
//
// The call is idempotent: only the first one puts a FIN on the wire.
func (s *stream) CloseWrite() error {
	select {
	case <-s.done:
		return nil
	default:
	}
	// The settings frame is what tells the peer the stream exists, and the peer's own
	// settings are what tell this side whether half-close is understood. Both directions
	// have to be on the wire before the FIN, and the server's answer is read
	// asynchronously, so negotiate after the handshake and before the shutdown.
	err := s.handshake(&s.writeDeadline, streamDeadlineWrite)
	if err != nil {
		s.Close()
		return err
	}
	if !s.session.waitPeerHalfClose(s) {
		return s.Close()
	}
	s.writeAccess.Lock()
	if !s.writeShutdown.CompareAndSwap(false, true) {
		s.writeAccess.Unlock()
		return nil
	}
	err = s.session.writeFrame(commandFIN, s.id, nil)
	peerFinished := s.peerFin.Load()
	s.writeAccess.Unlock()
	if peerFinished {
		// The peer already sent its FIN first. closeReadByPeer saw our write side
		// still open then, so it could only end the read direction. Our FIN is
		// the other half of the exchange: once it is written both directions
		// are shut and this stream must leave the session table instead of
		// waiting for a second peer FIN that the peer has no reason to send.
		s.finishFromPeer()
	}
	return err
}

func (s *stream) Close() error {
	firstForcedClose := s.forceCloseWrite.CompareAndSwap(false, true)
	closing := s.closeLocally(net.ErrClosed)
	s.discardRead(net.ErrClosed)
	// A blocked Write on this stream owns writeAccess until its socket I/O
	// returns. Explicit Close must bound that wait even if a peer full FIN
	// already performed the first local close (closing == false): interrupt
	// only this stream's active data write so the writer releases the mutex.
	// Install the deadline once, by the first explicit Close: repeated Close
	// calls must not keep replacing the timestamp the writer will observe.
	if firstForcedClose {
		s.session.interruptDataWrite(s)
	}
	if !closing {
		return nil
	}
	if s.handshakeAccess.TryLock() {
		defer s.handshakeAccess.Unlock()
		return s.closeLocked()
	}
	go func() {
		s.handshakeAccess.Lock()
		defer s.handshakeAccess.Unlock()
		s.closeLocked()
	}()
	return nil
}

// closeLocked finishes a full close and must be called with handshakeAccess held, so it
// cannot race the request frame or the peer's first view of the stream. A stream the peer
// never learned is only detached; anything else gets the full-close FINs.
func (s *stream) closeLocked() error {
	if !s.handshakeDone.Load() {
		// The peer never learned this stream, so there is nothing to notify.
		s.session.detachStream(s)
		return nil
	}
	return s.writeFullCloseLocked()
}

// writeFullCloseLocked puts the full close of a stream the peer already knows on the wire
// and removes it from the session. The caller must have closed the stream locally and be
// sure the peer has seen the stream: Close calls it under handshakeAccess after the
// request frame, and the SYNACK rejection path calls it once the peer has answered that
// frame.
//
// For a legacy peer one FIN still means "stream closed" and that is all there is to say.
// For a half-close-aware peer the FINs are told apart by repetition: the first one is
// the write shutdown, and a second one is the full-close notification. That second frame
// is what tells a peer which is still writing that this side is gone; without it the
// peer would keep writing a stream nobody reads.
func (s *stream) writeFullCloseLocked() error {
	if s.session.peerVersionKnown() && !s.session.peerHalfClose() {
		// A peer that settled its settings below halfCloseVersion is legacy: one FIN
		// closes the whole stream there and a second one would name a stream it already
		// removed.
		return s.session.finishStream(s, true)
	}
	// Half-close-aware peer, or one whose settings have not been read yet. The
	// unknown case cannot wait here - Close is the path that unblocks everything - so it
	// sends the notification a half-close-aware peer needs, which a legacy peer ignores:
	// its second FIN names a stream the first one already removed.
	s.writeAccess.Lock()
	firstFIN := s.writeShutdown.CompareAndSwap(false, true)
	peerFinished := s.peerFin.Load()
	var err error
	if firstFIN {
		err = s.session.writeFrame(commandFIN, s.id, nil)
	}
	if !peerFinished {
		// Either the peer has not sent its FIN yet (it may still be writing, so it has
		// to be told the stream is over) or this FIN is the notification itself.
		finErr := s.session.writeFrame(commandFIN, s.id, nil)
		if err == nil {
			err = finErr
		}
	}
	s.writeAccess.Unlock()
	s.session.detachStream(s)
	if err != nil && errors.Is(err, net.ErrClosed) {
		// The session is already gone - the drain or the connection teardown closed it
		// underneath this stream. There is nothing left to notify, and Close has to stay
		// idempotent: reporting "use of closed network connection" here would turn a
		// normal teardown race into an error the caller has to special-case.
		return nil
	}
	return err
}

// closeReadByPeer applies a FIN from a half-close-aware peer. The first FIN ends the
// reading direction only: the frames already queued stay readable and are followed by
// EOF, while the writing direction (the reply) stays open. A second FIN means the peer
// has finished the stream completely, so this side finishes as well.
func (s *stream) closeReadByPeer() {
	if s.peerFin.Swap(true) {
		s.finishFromPeer()
		return
	}
	s.endRead(io.EOF)
	if s.writeShutdown.Load() {
		// Both directions are shut down: neither side can send anything else.
		s.finishFromPeer()
	}
}

// finishFromPeer tears the local stream down after both FINs have been exchanged. No
// frame is sent: the peer already knows both directions are closed.
func (s *stream) finishFromPeer() {
	s.endRead(io.EOF)
	s.closeLocally(net.ErrClosed)
	s.session.detachStream(s)
}

func (s *stream) closeByPeer() {
	if s.closeLocally(net.ErrClosed) {
		s.session.finishStream(s, false)
	}
	s.endRead(io.EOF)
}

// sing-anytls 0.0.13 Stream.closeWithError routes through Session.streamClosed, which
// writes cmdFIN; only a peer-sent FIN and a session teardown skip the notification.
func (s *stream) closeWithError(err error) {
	if s.closeLocally(err) {
		s.session.finishStream(s, s.handshakeDone.Load())
	}
	s.endRead(err)
}

// closeRejectedByPeer finishes a stream the peer refused with a non-empty SYNACK. The
// peer has already answered the stream's SYN, so it knows the stream and the single FIN
// that closeWithError writes would only end this side's writing direction there: a
// half-close-aware peer would keep a stream this side already dropped until it gets the
// notification FIN. Finishing therefore goes through the full close. A legacy peer still
// gets the one FIN it understands, and a session teardown still falls back to
// closeWithError, which writes no frame at all.
//
// The frames are written off the read loop: the caller is the frame dispatcher, which
// must not park behind a congested session writer.
func (s *stream) closeRejectedByPeer(err error) {
	if !s.closeLocally(err) {
		s.endRead(err)
		return
	}
	s.endRead(err)
	go func() {
		s.handshakeAccess.Lock()
		defer s.handshakeAccess.Unlock()
		_ = s.writeFullCloseLocked()
	}()
}

func (s *stream) closeLocally(err error) bool {
	var closing bool
	s.closeOnce.Do(func() {
		s.closeErr = err
		close(s.done)
		closing = true
	})
	return closing
}

// commandSYNACK travels from the server to the client only; the reference server closes
// a stream whose client sends one, naming the address carried in the frame.
func (s *stream) HandshakeSuccess() error {
	if s.session.isClient {
		return nil
	}
	var reported bool
	s.reportOnce.Do(func() {
		reported = true
	})
	if !reported || s.session.peerVersion.Load() < protocolVersion {
		return nil
	}
	return s.session.writeFrame(commandSYNACK, s.id, nil)
}

func (s *stream) HandshakeFailure(err error) error {
	if s.session.isClient {
		return nil
	}
	var reported bool
	s.reportOnce.Do(func() {
		reported = true
	})
	if !reported || err == nil || s.session.peerVersion.Load() < protocolVersion {
		return nil
	}
	return s.session.writeFrame(commandSYNACK, s.id, []byte(err.Error()))
}

func (s *stream) NeedHandshakeForRead() bool {
	return !s.handshakeDone.Load()
}

func (s *stream) NeedHandshakeForWrite() bool {
	return !s.handshakeDone.Load()
}

func (s *stream) FrontHeadroom() int {
	return frameOverhead
}

func (s *stream) WriterMTU() int {
	return maxFrameSize
}

func (s *stream) LocalAddr() net.Addr {
	return s.session.conn.LocalAddr()
}

func (s *stream) RemoteAddr() net.Addr {
	return s.session.conn.RemoteAddr()
}

func (s *stream) SetReadDeadline(t time.Time) error {
	s.session.setStreamReadDeadline(s, t)
	return nil
}

func (s *stream) SetWriteDeadline(t time.Time) error {
	s.session.setStreamWriteDeadline(s, t)
	return nil
}

func (s *stream) SetDeadline(t time.Time) error {
	s.session.setStreamReadDeadline(s, t)
	return s.SetWriteDeadline(t)
}

var (
	_ N.ExtendedConn     = (*stream)(nil)
	_ N.WriteCloser      = (*stream)(nil)
	_ N.ReadWaiter       = (*stream)(nil)
	_ N.EarlyReader      = (*stream)(nil)
	_ N.EarlyWriter      = (*stream)(nil)
	_ N.FrontHeadroom    = (*stream)(nil)
	_ N.WriterWithMTU    = (*stream)(nil)
	_ N.HandshakeSuccess = (*stream)(nil)
	_ N.HandshakeFailure = (*stream)(nil)
)
