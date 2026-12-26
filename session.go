package anytls

import (
	std_bufio "bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/common/x/list"
)

type session struct {
	conn     net.Conn
	reader   *std_bufio.Reader
	isClient bool
	padding  *common.TypedValue[*paddingFactory]
	logger   logger.ContextLogger

	writeAccess chan struct{}
	pending     *buf.Buffer
	pendingLen  int
	sendPadding bool
	packetCount uint32

	// deadlineAccess protects the active socket writer and the per-stream
	// absolute read/write deadline handoff. Session.writeAccess serializes
	// writers; this lock lets a matching SetRead/WriteDeadline update the socket
	// deadline of an already blocked operation without affecting a control
	// frame, another stream, or the opposite direction of the same stream.
	deadlineAccess      sync.Mutex
	activeDataWrite     *stream
	activeDataWriteKind streamDeadlineKind

	streamAccess sync.RWMutex
	streams      map[uint32]*stream
	// pendingOpens counts callers that own a session result (either from the
	// coalesced creation or the idle list) but have not yet executed
	// openReservedStream. They are active demand, not idle capacity: hasStreams
	// includes them so trim/retire/idle/reuse decisions cannot close the session
	// in the hand-off window before the actual stream map entry exists.
	pendingOpens int
	streamID     atomic.Uint32
	// streamIDsExhausted is set once the monotonic uint32 ID space has been
	// consumed. IDs are never reused in a session: AnyTLS has no generation
	// field on the wire, so a late old FIN/PSH/SYNACK with a reused numeric ID
	// is indistinguishable from a frame for the new owner. Guarded by
	// streamAccess.
	streamIDsExhausted bool
	peerVersion        atomic.Uint32
	// peerVersionReady is closed once the peer's settings have been processed, whatever
	// version they carried: after that point peerVersion (0 for a legacy or malformed
	// peer) is the final answer. CloseWrite waits on it because a stream can be written
	// to before the server's settings frame has been read.
	peerVersionReady chan struct{}
	peerVersionOnce  sync.Once

	timeoutAccess    sync.Mutex
	openTimeout      *time.Timer
	openTimeoutArmed atomic.Bool

	closeOnce sync.Once
	closeErr  error
	done      chan struct{}

	client   *Client
	keepOnce atomic.Bool

	service          *Service
	serviceContext   context.Context
	source           M.Socksaddr
	settingsReceived bool

	// idleSince is UnixNano of the last transition to no active streams or
	// reserved opens. Atomic because stream removal marks it under streamAccess
	// before releaseSession takes client.access; cleanup reads it under
	// client.access and must not observe the previous active stream's timestamp.
	idleSince atomic.Int64
	element   *list.Element[*session]
	// retired marks a session the client's RetireSuspect removed from reuse while it still carried a
	// stream. It is guarded by the client's access lock, which is also where releaseSession decides
	// whether the session may be listed again, so a retired session can never be re-listed.
	retired bool
}

func newClientSession(client *Client, conn net.Conn) *session {
	factory := client.padding.Load()
	settingsData := settings{
		settingVersion:    strconv.Itoa(halfCloseVersion),
		settingClient:     client.clientMetadata,
		settingPaddingMD5: factory.md5Sum,
	}.Bytes()
	pending := buf.NewSize(frameOverhead + len(settingsData))
	putFrameHeader(pending.Extend(frameOverhead), commandSettings, 0, len(settingsData))
	common.Must1(pending.Write(settingsData))
	return &session{
		conn:        conn,
		reader:      std_bufio.NewReaderSize(conn, sessionReadBufferSize),
		isClient:    true,
		padding:     &client.padding,
		logger:      client.logger,
		writeAccess: make(chan struct{}, 1),
		pending:     pending,
		pendingLen:  pending.Len(),
		sendPadding: true,
		streams:     make(map[uint32]*stream),
		done:        make(chan struct{}),
		client:      client,

		peerVersionReady: make(chan struct{}),
	}
}

func newServerSession(ctx context.Context, service *Service, conn net.Conn, source M.Socksaddr) *session {
	return &session{
		conn:           conn,
		reader:         std_bufio.NewReaderSize(conn, sessionReadBufferSize),
		padding:        &service.padding,
		logger:         service.logger,
		writeAccess:    make(chan struct{}, 1),
		streams:        make(map[uint32]*stream),
		done:           make(chan struct{}),
		service:        service,
		serviceContext: ctx,
		source:         source,

		peerVersionReady: make(chan struct{}),
	}
}

func putFrameHeader(header []byte, command byte, streamID uint32, length int) {
	header[0] = command
	binary.BigEndian.PutUint32(header[1:5], streamID)
	binary.BigEndian.PutUint16(header[5:7], uint16(length))
}

func (s *session) IsClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *session) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.conn.SetDeadline(time.Now())
		s.timeoutAccess.Lock()
		if s.openTimeout != nil {
			s.openTimeout.Stop()
		}
		s.timeoutAccess.Unlock()
		s.closeErr = s.conn.Close()
		s.streamAccess.Lock()
		streams := s.streams
		s.streams = make(map[uint32]*stream)
		s.streamAccess.Unlock()
		for _, closing := range streams {
			closing.closeWithError(net.ErrClosed)
		}
		select {
		case s.writeAccess <- struct{}{}:
			if s.pending != nil {
				s.pending.Release()
				s.pending = nil
			}
			<-s.writeAccess
		default:
		}
		if s.client != nil {
			s.client.removeSession(s)
		}
	})
	return s.closeErr
}

func (s *session) openStream(destination M.Socksaddr) (*stream, error) {
	s.streamAccess.Lock()
	defer s.streamAccess.Unlock()
	return s.openStreamLocked(destination)
}

// reserveStreamOpen records a caller's claim on this session before it releases
// the pool lock. The matching openReservedStream consumes the reservation and
// atomically installs the stream under the same streamAccess lock, so there is
// no moment where hasStreams can transiently report zero for claimed demand.
func (s *session) reserveStreamOpen() {
	s.streamAccess.Lock()
	s.pendingOpens++
	s.streamAccess.Unlock()
}

func (s *session) openReservedStream(destination M.Socksaddr) (*stream, error) {
	s.streamAccess.Lock()
	defer s.streamAccess.Unlock()
	if s.pendingOpens <= 0 {
		return nil, E.New("anytls: stream open without reservation")
	}
	s.pendingOpens--
	return s.openStreamLocked(destination)
}

func (s *session) openStreamLocked(destination M.Socksaddr) (*stream, error) {
	if s.IsClosed() {
		return nil, net.ErrClosed
	}
	if s.streamIDsExhausted {
		return nil, errStreamIDExhausted
	}
	streamID := s.streamID.Add(1)
	if streamID == 0 {
		// Zero is the session/control frame ID and the uint32 space has wrapped.
		// Retire the session's allocator instead of returning to low IDs whose
		// previous owner may still have frames in flight. The caller closes this
		// exhausted session (DialContext does so for both idle and fresh paths)
		// and a subsequent demand creates a new TCP/TLS session with a new ID
		// space, so no old-generation frame can match a new owner.
		s.streamIDsExhausted = true
		return nil, errStreamIDExhausted
	}
	if _, loaded := s.streams[streamID]; loaded {
		// With monotonic one-time allocation this can only mean the allocator
		// state was externally corrupted. Never overwrite/lookup-collide a live
		// owner; refuse further allocation on this session.
		s.streamIDsExhausted = true
		return nil, errStreamIDExhausted
	}
	opened := newStream(streamID, s)
	opened.destination = destination
	s.streams[streamID] = opened
	return opened, nil
}

func (s *session) finishStream(target *stream, notify bool) error {
	streamID := target.id
	s.streamAccess.Lock()
	owned := s.streams[streamID] == target
	if owned {
		delete(s.streams, streamID)
		if len(s.streams) == 0 && s.pendingOpens == 0 {
			s.markIdleNow()
		}
	}
	s.streamAccess.Unlock()
	var err error
	if notify && owned && !s.IsClosed() {
		err = s.writeFrame(commandFIN, streamID, nil)
	}
	if s.client != nil && !s.IsClosed() {
		s.client.releaseSession(s)
	}
	return err
}

// detachStream removes a stream that has nothing left to send from the session, without
// writing a frame: a caller that has already completed the FIN exchange has nothing to
// tell the peer, and one that never handshook never had a peer-side stream at all.
func (s *session) detachStream(target *stream) {
	streamID := target.id
	s.streamAccess.Lock()
	if s.streams[streamID] == target {
		delete(s.streams, streamID)
		if len(s.streams) == 0 && s.pendingOpens == 0 {
			s.markIdleNow()
		}
	}
	s.streamAccess.Unlock()
	if s.client != nil && !s.IsClosed() {
		s.client.releaseSession(s)
	}
}

func (s *session) hasStreams() bool {
	s.streamAccess.RLock()
	defer s.streamAccess.RUnlock()
	return len(s.streams) > 0 || s.pendingOpens > 0
}

func (s *session) markIdleNow() {
	s.idleSince.Store(time.Now().UnixNano())
}

func (s *session) idleSinceTime() time.Time {
	return time.Unix(0, s.idleSince.Load())
}

// idleExpiryState reads emptiness (including reserved opens) and idleSince as
// one streamAccess snapshot. A caller must not check the timestamp and the
// stream count separately: the last Close deletes its map entry and writes the
// fresh timestamp under the same write lock, so reading both under this RLock
// observes either the still-active old state or the freshly idle new state.
func (s *session) idleExpiryState(deadline time.Time) (active bool, expired bool) {
	s.streamAccess.RLock()
	defer s.streamAccess.RUnlock()
	if len(s.streams) > 0 || s.pendingOpens > 0 {
		return true, false
	}
	return false, s.idleSinceTime().Before(deadline)
}

// setPeerVersion records the protocol version the peer advertised and settles the
// negotiation CloseWrite waits for. The store happens before the channel is closed so a
// waiter that wakes on the close always observes the version.
func (s *session) setPeerVersion(version int) {
	s.peerVersion.Store(uint32(version))
	s.peerVersionOnce.Do(func() {
		close(s.peerVersionReady)
	})
}

// markPeerVersionSettled ends the negotiation without a version: the peer is legacy (or
// sent settings this implementation cannot parse), which is the final answer.
func (s *session) markPeerVersionSettled() {
	s.peerVersionOnce.Do(func() {
		close(s.peerVersionReady)
	})
}

// peerHalfClose reports whether the peer advertised half-close support.
func (s *session) peerHalfClose() bool {
	return s.peerVersion.Load() >= halfCloseVersion
}

// peerVersionKnown reports whether the peer's settings have been processed. Until then
// peerVersion says nothing about the peer: a FIN sent before that point may still meet a
// legacy peer or a half-close-aware one.
func (s *session) peerVersionKnown() bool {
	select {
	case <-s.peerVersionReady:
		return true
	default:
		return false
	}
}

// waitPeerHalfClose waits for the peer's settings to be processed and reports whether it
// advertised half-close support. A stream can carry data before the server's settings
// frame has been read, so this is what keeps CloseWrite from guessing; a peer that never
// sends settings is treated as legacy after halfCloseNegotiationTimeout.
func (s *session) waitPeerHalfClose(target *stream) bool {
	select {
	case <-s.done:
		return false
	default:
	}
	select {
	case <-s.peerVersionReady:
		return s.peerHalfClose()
	default:
	}
	timer := time.NewTimer(halfCloseNegotiationTimeout)
	defer timer.Stop()
	select {
	case <-s.peerVersionReady:
		return s.peerHalfClose()
	case <-target.done:
		return false
	case <-s.done:
		return false
	case <-timer.C:
		return s.peerHalfClose()
	}
}

// sing-anytls 0.0.11 session.Session.OpenStream: the reference client only arms the
// stream-open watchdog from the second stream of a session onwards, because the first
// stream is opened on a connection that has just been established.
func (s *session) armOpenTimeout(streamID uint32) {
	if !s.isClient || streamID < 2 || s.peerVersion.Load() < protocolVersion {
		return
	}
	s.timeoutAccess.Lock()
	if s.openTimeout == nil {
		s.openTimeout = time.AfterFunc(streamOpenTimeout, func() {
			s.Close()
		})
	} else {
		s.openTimeout.Reset(streamOpenTimeout)
	}
	s.openTimeoutArmed.Store(true)
	s.timeoutAccess.Unlock()
}

func (s *session) stopOpenTimeout() {
	s.timeoutAccess.Lock()
	if s.openTimeout != nil {
		s.openTimeout.Stop()
	}
	s.openTimeoutArmed.Store(false)
	s.timeoutAccess.Unlock()
}

func (s *session) discard(length int) error {
	if length == 0 {
		return nil
	}
	_, err := s.reader.Discard(length)
	return err
}

func (s *session) readFrame(length int) (*buf.Buffer, error) {
	buffer := buf.NewSize(length)
	_, err := buffer.ReadFullFrom(s.reader, length)
	if err != nil {
		buffer.Release()
		return nil, err
	}
	return buffer, nil
}

func (s *session) readLoop() error {
	var header [frameOverhead]byte
	for {
		_, err := io.ReadFull(s.reader, header[:])
		if err != nil {
			return err
		}
		// sing-box servers up to 1.14 never send cmdSYNACK for streams served by
		// hijack-dns, so any frame from the peer has to disarm the watchdog.
		if s.openTimeoutArmed.Load() {
			s.stopOpenTimeout()
		}
		streamID := binary.BigEndian.Uint32(header[1:5])
		length := int(binary.BigEndian.Uint16(header[5:7]))
		switch header[0] {
		case commandPSH:
			err = s.handlePush(streamID, length)
		case commandSYN:
			err = s.handleSYN(streamID, length)
		case commandSYNACK:
			err = s.handleSYNACK(streamID, length)
		case commandFIN:
			err = s.handleFIN(streamID, length)
		case commandSettings:
			err = s.handleSettings(length)
		case commandServerSettings:
			err = s.handleServerSettings(length)
		case commandUpdatePaddingScheme:
			err = s.handleUpdatePaddingScheme(length)
		case commandAlert:
			err = s.handleAlert(length)
		case commandHeartRequest:
			err = s.discard(length)
			if err == nil {
				err = s.writeFrame(commandHeartResponse, streamID, nil)
			}
		default:
			err = s.discard(length)
		}
		if err != nil {
			return err
		}
	}
}

func (s *session) handlePush(streamID uint32, length int) error {
	if length == 0 {
		return nil
	}
	s.streamAccess.RLock()
	target := s.streams[streamID]
	s.streamAccess.RUnlock()
	if target == nil {
		return s.discard(length)
	}
	options := target.readWaitOptions.Load()
	buffer := options.NewBufferSize(length)
	_, err := buffer.ReadFullFrom(s.reader, length)
	if err != nil {
		buffer.Release()
		return err
	}
	options.PostReturn(buffer)
	target.push(buffer)
	return nil
}

func (s *session) handleSYN(streamID uint32, length int) error {
	if s.isClient {
		return s.discard(length)
	}
	if !s.settingsReceived {
		s.writeFrame(commandAlert, 0, []byte(ErrMissingSettings.Error()))
		return ErrMissingSettings
	}
	err := s.discard(length)
	if err != nil {
		return err
	}
	s.streamAccess.Lock()
	if s.IsClosed() {
		s.streamAccess.Unlock()
		return net.ErrClosed
	}
	_, loaded := s.streams[streamID]
	if loaded {
		s.streamAccess.Unlock()
		return nil
	}
	accepted := newStream(streamID, s)
	accepted.handshakeDone.Store(true)
	s.streams[streamID] = accepted
	s.streamAccess.Unlock()
	go s.service.acceptStream(s, accepted)
	return nil
}

func (s *session) handleSYNACK(streamID uint32, length int) error {
	if !s.isClient {
		return s.discard(length)
	}
	if length == 0 {
		return nil
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	message := string(buffer.Bytes())
	buffer.Release()
	s.streamAccess.RLock()
	target := s.streams[streamID]
	s.streamAccess.RUnlock()
	if target != nil {
		// A non-empty SYNACK is a rejection: the peer knows the stream, so this has to
		// be a full close or a half-close-aware peer keeps its side of it open.
		target.closeRejectedByPeer(E.New("anytls: remote: ", message))
	}
	return nil
}

func (s *session) handleFIN(streamID uint32, length int) error {
	err := s.discard(length)
	if err != nil {
		return err
	}
	if s.peerVersion.Load() < halfCloseVersion {
		// Legacy peer: FIN closes the whole stream and is never answered.
		s.streamAccess.Lock()
		target := s.streams[streamID]
		delete(s.streams, streamID)
		if target != nil && len(s.streams) == 0 && s.pendingOpens == 0 {
			s.markIdleNow()
		}
		s.streamAccess.Unlock()
		if target != nil {
			target.closeByPeer()
		}
		return nil
	}
	s.streamAccess.RLock()
	target := s.streams[streamID]
	s.streamAccess.RUnlock()
	if target != nil {
		// Half-close-aware peer: the first FIN only ends the reading direction, a
		// second one finishes the stream. The stream is kept so the writing direction
		// (and any reply already queued behind the FIN) still works.
		target.closeReadByPeer()
	}
	return nil
}

func (s *session) handleSettings(length int) error {
	if s.isClient || length == 0 {
		return s.discard(length)
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	peerSettings := parseSettings(buffer.Bytes())
	buffer.Release()
	s.settingsReceived = true
	factory := s.padding.Load()
	if peerSettings[settingPaddingMD5] != factory.md5Sum && len(factory.rawScheme) <= maxFrameSize {
		err = s.writeFrame(commandUpdatePaddingScheme, 0, factory.rawScheme)
		if err != nil {
			return err
		}
	}
	version, err := strconv.Atoi(peerSettings[settingVersion])
	if err != nil || version < protocolVersion {
		// The peer is final: it will not use any version-2 behaviour, so it is legacy
		// for half-close too. Settle the negotiation so CloseWrite does not wait for a
		// server-settings frame that will never be sent.
		s.markPeerVersionSettled()
		return nil
	}
	s.setPeerVersion(version)
	return s.writeFrame(commandServerSettings, 0, settings{settingVersion: strconv.Itoa(halfCloseVersion)}.Bytes())
}

func (s *session) handleServerSettings(length int) error {
	if !s.isClient || length == 0 {
		return s.discard(length)
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	version, err := strconv.Atoi(parseSettings(buffer.Bytes())[settingVersion])
	buffer.Release()
	if err == nil && version > 0 {
		s.setPeerVersion(version)
	} else {
		s.markPeerVersionSettled()
	}
	return nil
}

func (s *session) handleUpdatePaddingScheme(length int) error {
	if !s.isClient || length == 0 {
		return s.discard(length)
	}
	rawScheme := make([]byte, length)
	_, err := io.ReadFull(s.reader, rawScheme)
	if err != nil {
		return err
	}
	factory, err := newPaddingFactory(rawScheme)
	if err != nil {
		s.logger.Warn(E.Cause(err, "anytls: update padding scheme"))
		return nil
	}
	s.padding.Store(factory)
	s.logger.Debug("anytls: padding scheme updated: ", factory.md5Sum)
	return nil
}

func (s *session) handleAlert(length int) error {
	if length == 0 {
		return nil
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	// sing-anytls 0.0.13 session.recvLoop surfaces the alert text on the client only,
	// and ends the session either way.
	if !s.isClient {
		buffer.Release()
		return net.ErrClosed
	}
	alert := E.New("anytls: alert from peer: ", string(buffer.Bytes()))
	buffer.Release()
	s.logger.Error(alert)
	return alert
}

func (s *session) lockWriteUntil(target *stream, limit *pipe.Deadline) error {
	select {
	case <-target.done:
		return target.closeErr
	case <-limit.Wait():
		return os.ErrDeadlineExceeded
	default:
	}
	select {
	case s.writeAccess <- struct{}{}:
		return nil
	case <-limit.Wait():
		return os.ErrDeadlineExceeded
	case <-target.done:
		return target.closeErr
	}
}

func (s *session) lockWriteUntilDeadline(deadline time.Time) error {
	select {
	case <-s.done:
		return net.ErrClosed
	default:
	}
	select {
	case s.writeAccess <- struct{}{}:
		return nil
	case <-s.done:
		return net.ErrClosed
	default:
	}
	timeout := time.Until(deadline)
	if timeout <= 0 {
		return os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case s.writeAccess <- struct{}{}:
		return nil
	case <-s.done:
		return net.ErrClosed
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}

func (s *session) unlockWrite() {
	<-s.writeAccess
}

func (s *session) write(target *stream, buffer *buf.Buffer, limit *pipe.Deadline) error {
	err := s.lockWriteUntil(target, limit)
	if err != nil {
		buffer.Release()
		return err
	}
	s.beginDataWriteLocked(target, streamDeadlineWrite)
	err = s.writeLocked(buffer)
	s.endDataWriteLocked(target)
	s.unlockWrite()
	if err != nil {
		s.Close()
	}
	return err
}

// sing-anytls 0.0.13 Session.OpenStream writes cmdSYN as its own padded record and
// Client.CreateProxy writes the destination without any payload as the next one; only on
// a new session are both still buffered behind the settings frame and flushed as one record.
func (s *session) writeRequest(target *stream, request *buf.Buffer, limit *pipe.Deadline, kind streamDeadlineKind) error {
	err := s.lockWriteUntil(target, limit)
	if err != nil {
		request.Release()
		return err
	}
	s.armOpenTimeout(target.id)
	s.beginDataWriteLocked(target, kind)
	if s.pending != nil {
		err = s.writeLocked(request)
	} else {
		err = s.writePacketLocked(request.To(frameOverhead))
		if err == nil {
			err = s.writePacketLocked(request.From(frameOverhead))
		}
		request.Release()
	}
	s.endDataWriteLocked(target)
	s.unlockWrite()
	if err != nil {
		s.Close()
	}
	return err
}

// beginDataWriteLocked applies the deadline of the operation that initiated
// this socket write: Write uses the stream's write deadline, while a lazy
// handshake initiated by Read uses the read deadline. The caller holds
// session.writeAccess. A matching SetRead/WriteDeadline may update the socket
// concurrently while blocked; endDataWriteLocked clears it before releasing the
// writer role so control frames keep their own independent deadline.
func (s *session) beginDataWriteLocked(target *stream, kind streamDeadlineKind) {
	s.deadlineAccess.Lock()
	s.activeDataWrite = target
	s.activeDataWriteKind = kind
	if target.forceCloseWrite.Load() {
		// Close observed no active writer because this operation had not
		// registered yet. Publish the registration under deadlineAccess with
		// an already expired deadline: the pending Write must enter the
		// transport (the close path may be waiting for it) but must not block,
		// even if the stored per-stream deadline was zero.
		_ = s.conn.SetWriteDeadline(time.Now())
		s.deadlineAccess.Unlock()
		return
	}
	deadline := target.writeDeadlineValue
	if kind == streamDeadlineRead {
		deadline = target.readDeadlineValue
	}
	if deadline.IsZero() {
		_ = s.conn.SetWriteDeadline(time.Time{})
	} else {
		_ = s.conn.SetWriteDeadline(deadline)
	}
	s.deadlineAccess.Unlock()
}

func (s *session) endDataWriteLocked(target *stream) {
	s.deadlineAccess.Lock()
	if s.activeDataWrite == target {
		s.activeDataWrite = nil
		s.activeDataWriteKind = streamDeadlineWrite
	}
	_ = s.conn.SetWriteDeadline(time.Time{})
	s.deadlineAccess.Unlock()
}

// interruptDataWrite makes a blocked socket write return promptly when the
// stream that owns the session's writer is being closed. It only touches the
// shared socket deadline while target is the active data writer; another
// stream's write, a queued control frame, and an idle session are unaffected.
// The writer clears the deadline in endDataWriteLocked after observing the
// timeout and releases writeAccess, allowing the close path to proceed.
func (s *session) interruptDataWrite(target *stream) {
	s.deadlineAccess.Lock()
	if s.activeDataWrite == target {
		_ = s.conn.SetWriteDeadline(time.Now())
	}
	s.deadlineAccess.Unlock()
}

func (s *session) setStreamWriteDeadline(target *stream, deadline time.Time) {
	s.deadlineAccess.Lock()
	if target.forceCloseWrite.Load() {
		// The stream is locally closed and Close may have already set the
		// immediate interrupt deadline for its blocked data write. Do not let
		// a concurrent setter re-arm that writer and undo the interrupt.
		s.deadlineAccess.Unlock()
		return
	}
	target.writeDeadlineValue = deadline
	target.writeDeadline.Set(deadline)
	if s.activeDataWrite == target && s.activeDataWriteKind == streamDeadlineWrite {
		_ = s.conn.SetWriteDeadline(deadline)
	}
	s.deadlineAccess.Unlock()
}

func (s *session) setStreamReadDeadline(target *stream, deadline time.Time) {
	s.deadlineAccess.Lock()
	if target.forceCloseWrite.Load() {
		// See setStreamWriteDeadline: after local close a read-deadline setter
		// must not undo the active lazy-handshake/data writer interrupt.
		s.deadlineAccess.Unlock()
		return
	}
	target.readDeadlineValue = deadline
	target.readDeadline.Set(deadline)
	if s.activeDataWrite == target && s.activeDataWriteKind == streamDeadlineRead {
		// A Read-triggered lazy handshake is the one read-path operation that
		// writes to the shared socket. Only that operation follows readDeadline;
		// data writes and control frames on the same session do not.
		_ = s.conn.SetWriteDeadline(deadline)
	}
	s.deadlineAccess.Unlock()
}

func (s *session) writeData(target *stream, data []byte) (int, error) {
	dataLen := len(data)
	if dataLen == 0 {
		return 0, nil
	}
	frameCount := (dataLen + maxFrameSize - 1) / maxFrameSize
	frame := buf.NewSize(dataLen + frameCount*frameOverhead)
	for len(data) > 0 {
		chunkLen := min(len(data), maxFrameSize)
		putFrameHeader(frame.Extend(frameOverhead), commandPSH, target.id, chunkLen)
		common.Must1(frame.Write(data[:chunkLen]))
		data = data[chunkLen:]
	}
	err := s.write(target, frame, &target.writeDeadline)
	if err != nil {
		return 0, err
	}
	return dataLen, nil
}

func (s *session) writeFrame(command byte, streamID uint32, data []byte) error {
	if len(data) > maxFrameSize {
		return E.New("anytls: control frame too large: ", len(data))
	}
	frame := buf.NewSize(frameOverhead + len(data))
	putFrameHeader(frame.Extend(frameOverhead), command, streamID, len(data))
	common.Must1(frame.Write(data))
	deadline := time.Now().Add(controlFrameWriteTimeout)
	err := s.lockWriteUntilDeadline(deadline)
	if err != nil {
		frame.Release()
		s.Close()
		return err
	}
	s.conn.SetWriteDeadline(deadline)
	err = s.writeLocked(frame)
	if err == nil {
		s.conn.SetWriteDeadline(time.Time{})
	}
	s.unlockWrite()
	if err != nil {
		s.Close()
	}
	return err
}

func (s *session) writeLocked(buffer *buf.Buffer) error {
	pending := s.pending
	if pending != nil {
		s.pending = nil
		defer pending.Release()
		if buffer.Start() >= pending.Len() {
			copy(buffer.ExtendHeader(pending.Len()), pending.Bytes())
		} else {
			combined := buf.NewSize(pending.Len() + buffer.Len())
			common.Must1(combined.Write(pending.Bytes()))
			common.Must1(combined.Write(buffer.Bytes()))
			buffer.Release()
			buffer = combined
		}
	}
	defer func() {
		buffer.Release()
	}()
	return s.writePacketLocked(buffer.Bytes())
}

func (s *session) writePacketLocked(data []byte) error {
	if !s.sendPadding {
		return common.Error(s.conn.Write(data))
	}
	s.packetCount++
	factory := s.padding.Load()
	if s.packetCount >= factory.stop {
		s.sendPadding = false
		return common.Error(s.conn.Write(data))
	}
	for _, size := range factory.GenerateRecordPayloadSizes(s.packetCount) {
		if size == paddingCheckMark {
			if len(data) == 0 {
				return nil
			}
			continue
		}
		if len(data) > size {
			_, err := s.conn.Write(data[:size])
			if err != nil {
				return err
			}
			data = data[size:]
			continue
		}
		wasteCount := (size + maxFrameSize - 1) / maxFrameSize
		record := buf.NewSize(size + wasteCount*frameOverhead)
		if len(data) > 0 {
			common.Must1(record.Write(data))
			data = nil
			for remaining := size - record.Len(); remaining > frameOverhead; {
				wasteLen := min(remaining-frameOverhead, maxFrameSize)
				putFrameHeader(record.Extend(frameOverhead), commandWaste, 0, wasteLen)
				common.Must(record.WriteZeroN(wasteLen))
				remaining -= frameOverhead + wasteLen
			}
		} else {
			for remaining := size; remaining > 0; {
				wasteLen := min(remaining, maxFrameSize)
				putFrameHeader(record.Extend(frameOverhead), commandWaste, 0, wasteLen)
				common.Must(record.WriteZeroN(wasteLen))
				remaining -= wasteLen
			}
		}
		_, err := s.conn.Write(record.Bytes())
		record.Release()
		if err != nil {
			return err
		}
	}
	if len(data) == 0 {
		return nil
	}
	return common.Error(s.conn.Write(data))
}
