package notify

// allowLoopback lets this package's own tests post to an httptest server
// on 127.0.0.1. Nothing else sets it: a webhook must never reach a service
// listening on the aegis host itself, so loopback addresses are refused
// both when the URL is checked and when the connection is dialed.
var allowLoopback = false
