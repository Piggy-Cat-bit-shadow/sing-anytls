package anytls

import (
	"context"
	"net"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	commandWaste               = 0
	commandSYN                 = 1
	commandPSH                 = 2
	commandFIN                 = 3
	commandSettings            = 4
	commandAlert               = 5
	commandUpdatePaddingScheme = 6
	commandSYNACK              = 7
	commandHeartRequest        = 8
	commandHeartResponse       = 9
	commandServerSettings      = 10
)

const (
	// protocolVersion is the minimum peer version for the version-2 behaviours: SYNACK,
	// the stream-open watchdog and the server-settings frame.
	protocolVersion = 2
	// halfCloseVersion is the settings version this implementation advertises. A peer
	// that advertises at least this version reads FIN as a half-close and a repeated
	// FIN as a full close (see stream.CloseWrite and stream.closeReadByPeer). The
	// capability is negotiated through the existing settings frame, so the wire format
	// does not change: no field, command or length is added.
	halfCloseVersion      = 3
	frameOverhead         = 7
	maxFrameSize          = 0xffff
	passwordLen           = 32
	sessionReadBufferSize = 4096
)

const (
	settingVersion    = "v"
	settingClient     = "client"
	settingPaddingMD5 = "padding-md5"
)

const (
	defaultIdleSessionCheckInterval = 30 * time.Second
	defaultIdleSessionTimeout       = 30 * time.Second
	minimumIdleSessionInterval      = 5 * time.Second
	streamOpenTimeout               = 3 * time.Second
	controlFrameWriteTimeout        = 5 * time.Second
	// halfCloseNegotiationTimeout bounds how long CloseWrite waits for the peer's
	// settings frame before it gives up and treats the peer as legacy. The frame is sent
	// by the server as soon as it has read the client's settings, so this only fires for
	// a peer that never sends one.
	halfCloseNegotiationTimeout = 3 * time.Second
)

var (
	ErrAuthentication    = E.New("anytls: authentication failed")
	ErrMissingSettings   = E.New("anytls: client did not send its settings")
	ErrPaddingScheme     = E.New("anytls: invalid padding scheme")
	ErrFallbackClosed    = E.New("anytls: fallback disabled")
	errStreamIDExhausted = E.New("anytls: stream ID space exhausted")
)

type DialOutFunc = func(ctx context.Context) (net.Conn, error)
