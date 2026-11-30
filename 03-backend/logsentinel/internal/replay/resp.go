// Package replay is the v2 distributed replay gate: a partitioned,
// time-bucketed Cuckoo filter in Valkey (or Redis), checked and updated by one
// atomic Lua script, so any number of stateless API nodes share it.
package replay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// conn speaks just enough RESP2 for EVALSHA, SCRIPT LOAD and PING.
type conn struct {
	c net.Conn
	r *bufio.Reader
}

// ServerError is an error reply from Valkey (e.g. NOSCRIPT).
type ServerError string

func (e ServerError) Error() string { return "valkey: " + string(e) }

// pool is a small connection pool.
type pool struct {
	addr  string
	idle  chan *conn
	limit chan struct{}
}

func newPool(addr string, size int) *pool {
	return &pool{addr: addr, idle: make(chan *conn, size), limit: make(chan struct{}, size)}
}

func (p *pool) do(ctx context.Context, args ...[]byte) (any, error) {
	select {
	case p.limit <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-p.limit }()
	var c *conn
	select {
	case c = <-p.idle:
	default:
		d := net.Dialer{Timeout: 2 * time.Second}
		nc, err := d.DialContext(ctx, "tcp", p.addr)
		if err != nil {
			return nil, err
		}
		c = &conn{c: nc, r: bufio.NewReader(nc)}
	}
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.c.SetDeadline(deadline)
	v, err := c.roundTrip(args)
	var se ServerError
	if err != nil && !errors.As(err, &se) {
		_ = c.c.Close() // broken connection: do not reuse
		return nil, err
	}
	select {
	case p.idle <- c:
	default:
		_ = c.c.Close()
	}
	return v, err
}

func (p *pool) close() {
	for {
		select {
		case c := <-p.idle:
			_ = c.c.Close()
		default:
			return
		}
	}
}

func (c *conn) roundTrip(args [][]byte) (any, error) {
	buf := make([]byte, 0, 256)
	buf = append(buf, '*')
	buf = strconv.AppendInt(buf, int64(len(args)), 10)
	buf = append(buf, '\r', '\n')
	for _, a := range args {
		buf = append(buf, '$')
		buf = strconv.AppendInt(buf, int64(len(a)), 10)
		buf = append(buf, '\r', '\n')
		buf = append(buf, a...)
		buf = append(buf, '\r', '\n')
	}
	if _, err := c.c.Write(buf); err != nil {
		return nil, err
	}
	return c.read()
}

func (c *conn) read() (any, error) {
	line, err := c.r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if len(line) < 3 {
		return nil, errors.New("valkey: short reply")
	}
	body := line[1 : len(line)-2]
	switch line[0] {
	case '+':
		return body, nil
	case '-':
		return nil, ServerError(body)
	case ':':
		return strconv.ParseInt(body, 10, 64)
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil || n < 0 {
			return nil, err
		}
		b := make([]byte, n+2)
		if _, err := io.ReadFull(c.r, b); err != nil {
			return nil, err
		}
		return string(b[:n]), nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil || n < 0 {
			return nil, err
		}
		out := make([]any, n)
		for i := range out {
			if out[i], err = c.read(); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("valkey: unexpected reply %q", line)
}
