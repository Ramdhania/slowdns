package server

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	muxStatusNew       = 1
	muxStatusKeep      = 2
	muxStatusEnd       = 3
	muxStatusKeepAlive = 4

	muxOptData  = 1
	muxOptError = 2

	muxMaxSubs = 128
)

type muxSub struct {
	id      uint16
	network byte
	conn    net.Conn
	cancel  context.CancelFunc
	once    sync.Once
}

func (sub *muxSub) close() {
	sub.once.Do(func() {
		if sub.cancel != nil {
			sub.cancel()
		}
		if sub.conn != nil {
			_ = sub.conn.Close()
		}
	})
}

func parseMuxTarget(meta []byte) (netType byte, host string, port int, ok bool) {
	// meta starts after the 4-byte session header:
	// [network(1)] [port(2)] [addrType(1)] [addr(...)] [optional globalID(8)]
	if len(meta) < 5 {
		return 0, "", 0, false
	}
	netType = meta[0]
	if netType != 1 && netType != 2 {
		return 0, "", 0, false
	}
	port = int(binary.BigEndian.Uint16(meta[1:3]))
	if port == 0 {
		return 0, "", 0, false
	}
	atyp := meta[3]
	rest := meta[4:]
	switch atyp {
	case 1: // IPv4
		if len(rest) < 4 {
			return 0, "", 0, false
		}
		host = net.IP(rest[:4]).String()
		return netType, host, port, true
	case 2: // Domain
		if len(rest) < 1 {
			return 0, "", 0, false
		}
		dlen := int(rest[0])
		if dlen == 0 || len(rest) < 1+dlen {
			return 0, "", 0, false
		}
		host = string(rest[1 : 1+dlen])
		if strings.ContainsAny(host, "\x00\r\n") || len(host) > 253 {
			return 0, "", 0, false
		}
		return netType, host, port, true
	case 3: // IPv6: redirect DNS (port 53) to IPv4 public resolver; reject other IPv6
		if (port == 53 || port == 853) && len(rest) >= 16 {
			return netType, "1.1.1.1", port, true
		}
		return netType, "", port, false
	default:
		return 0, "", 0, false
	}
}

func (s *Server) handleMux(rw net.Conn, acc *liveAccount) {
	var writeMu sync.Mutex
	writeFrame := func(sid uint16, status byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if len(payload) > 0 {
			if len(payload) > 65535 {
				payload = payload[:65535]
			}
			frame := make([]byte, 8+len(payload))
			binary.BigEndian.PutUint16(frame[0:2], 4)
			binary.BigEndian.PutUint16(frame[2:4], sid)
			frame[4] = status
			frame[5] = muxOptData
			binary.BigEndian.PutUint16(frame[6:8], uint16(len(payload)))
			copy(frame[8:], payload)
			_, err := rw.Write(frame)
			return err
		}
		var frame [6]byte
		binary.BigEndian.PutUint16(frame[0:2], 4)
		binary.BigEndian.PutUint16(frame[2:4], sid)
		frame[4] = status
		frame[5] = 0
		_, err := rw.Write(frame[:])
		return err
	}

	var subsMu sync.Mutex
	subs := make(map[uint16]*muxSub)
	var subWG sync.WaitGroup

	closeAll := func() {
		subsMu.Lock()
		all := make([]*muxSub, 0, len(subs))
		for id, sub := range subs {
			all = append(all, sub)
			delete(subs, id)
		}
		subsMu.Unlock()
		for _, sub := range all {
			sub.close()
		}
	}
	defer func() {
		closeAll()
		subWG.Wait()
	}()

	startSub := func(sid uint16, netType byte, host string, port int) (*muxSub, error) {
		ctx, cancel := context.WithTimeout(s.ctx, 12*time.Second)
		netName := "tcp4"
		if netType == 2 {
			netName = "udp4"
		}
		remote, err := s.dial(ctx, netName, net.JoinHostPort(host, strconv.Itoa(port)))
		cancel()
		if err != nil {
			s.stats.connectFail.Add(1)
			s.setLastConnectErr(err)
			return nil, err
		}

		s.connectionsMu.Lock()
		if s.ctx.Err() != nil {
			s.connectionsMu.Unlock()
			_ = remote.Close()
			return nil, errors.New("server shutting down")
		}
		s.connections[remote] = true
		s.connectionsMu.Unlock()

		subCtx, subCancel := context.WithCancel(s.ctx)
		sub := &muxSub{
			id:      sid,
			network: netType,
			conn:    remote,
			cancel:  subCancel,
		}

		subsMu.Lock()
		if old, exists := subs[sid]; exists {
			old.close()
		}
		if len(subs) >= muxMaxSubs {
			subsMu.Unlock()
			sub.close()
			s.connectionsMu.Lock()
			delete(s.connections, remote)
			s.connectionsMu.Unlock()
			return nil, errors.New("mux sub-session limit")
		}
		subs[sid] = sub
		subsMu.Unlock()

		if netType == 2 {
			s.stats.udp.Add(1)
		} else {
			s.stats.tcp.Add(1)
		}

		subWG.Add(1)
		go func() {
			defer subWG.Done()
			defer func() {
				sub.close()
				subsMu.Lock()
				if cur, ok := subs[sid]; ok && cur == sub {
					delete(subs, sid)
				}
				subsMu.Unlock()
				s.connectionsMu.Lock()
				delete(s.connections, remote)
				s.connectionsMu.Unlock()
				_ = writeFrame(sid, muxStatusEnd, nil)
			}()

			buf := make([]byte, 32*1024)
			idleTimeout := 2 * time.Minute
			if netType == 2 {
				idleTimeout = 60 * time.Second
			}
			for {
				select {
				case <-subCtx.Done():
					return
				default:
				}
				_ = remote.SetReadDeadline(time.Now().Add(idleTimeout))
				n, err := remote.Read(buf)
				if n > 0 {
					if !s.accounts.AddUsage(acc, int64(n)) {
						s.stats.quotaExceeded.Add(1)
						s.accounts.KickAccount(acc.uuid)
						_ = rw.Close()
						return
					}
					if err := writeFrame(sid, muxStatusKeep, buf[:n]); err != nil {
						return
					}
					s.stats.rx.Add(int64(n))
					if netType == 2 {
						s.stats.udpRX.Add(1)
					}
					_ = rw.SetDeadline(time.Now().Add(5 * time.Minute))
				}
				if err != nil {
					return
				}
			}
		}()
		return sub, nil
	}

	_ = rw.SetDeadline(time.Now().Add(5 * time.Minute))
	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(rw, lenBuf[:]); err != nil {
			return
		}
		metaLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if metaLen < 4 || metaLen > 1024 {
			s.setLastDropReason("mux invalid meta length")
			return
		}
		meta := make([]byte, metaLen)
		if _, err := io.ReadFull(rw, meta); err != nil {
			return
		}

		sid := binary.BigEndian.Uint16(meta[0:2])
		status := meta[2]
		opt := meta[3]

		var payload []byte
		if (opt & muxOptData) != 0 {
			var dLenBuf [2]byte
			if _, err := io.ReadFull(rw, dLenBuf[:]); err != nil {
				return
			}
			dLen := int(binary.BigEndian.Uint16(dLenBuf[:]))
			if dLen > 0 {
				payload = make([]byte, dLen)
				if _, err := io.ReadFull(rw, payload); err != nil {
					return
				}
			}
		}

		_ = rw.SetDeadline(time.Now().Add(5 * time.Minute))

		switch status {
		case muxStatusKeepAlive:
			continue

		case muxStatusEnd:
			subsMu.Lock()
			sub := subs[sid]
			delete(subs, sid)
			subsMu.Unlock()
			if sub != nil {
				sub.close()
			}

		case muxStatusNew:
			netType, host, port, ok := parseMuxTarget(meta[4:])
			if !ok {
				_ = writeFrame(sid, muxStatusEnd, nil)
				continue
			}
			sub, err := startSub(sid, netType, host, port)
			if err != nil {
				_ = writeFrame(sid, muxStatusEnd, nil)
				continue
			}
			if len(payload) > 0 {
				if !s.accounts.AddUsage(acc, int64(len(payload))) {
					s.stats.quotaExceeded.Add(1)
					s.accounts.KickAccount(acc.uuid)
					return
				}
				if _, err := sub.conn.Write(payload); err != nil {
					sub.close()
				} else {
					s.stats.tx.Add(int64(len(payload)))
					if sub.network == 2 {
						s.stats.udpTX.Add(1)
					}
				}
			}

		case muxStatusKeep:
			subsMu.Lock()
			sub := subs[sid]
			subsMu.Unlock()

			// XUDP cone mode can attach a new target address on Keep frames.
			if sub == nil && len(meta) > 4 {
				if netType, host, port, ok := parseMuxTarget(meta[4:]); ok {
					if created, err := startSub(sid, netType, host, port); err == nil {
						sub = created
					}
				}
			}
			if sub == nil {
				continue
			}
			if len(payload) > 0 {
				if !s.accounts.AddUsage(acc, int64(len(payload))) {
					s.stats.quotaExceeded.Add(1)
					s.accounts.KickAccount(acc.uuid)
					return
				}
				if _, err := sub.conn.Write(payload); err != nil {
					sub.close()
				} else {
					s.stats.tx.Add(int64(len(payload)))
					if sub.network == 2 {
						s.stats.udpTX.Add(1)
					}
				}
			}
		}
	}
}
