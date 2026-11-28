package sigauth

import (
	"net/http"
	"strconv"
	"time"
)

// SignRequest adds authentication headers to req. body must be exactly the
// bytes that will be sent. A fresh nonce is generated per call, so a client
// retry produces a new signature while keeping the same Idempotency-Key.
func SignRequest(req *http.Request, keyID, secret string, body []byte, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	nonce := NewNonce()
	sts := StringToSign(req.Method, req.URL.RequestURI(), ts, nonce, req.Header.Get(HeaderIdempotency), body)
	req.Header.Set(HeaderKeyID, keyID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, Sign([]byte(secret), sts))
}
