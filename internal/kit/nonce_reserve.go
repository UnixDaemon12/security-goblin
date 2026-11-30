package kit

// RevokeReserve is how many revoke nonces a key's cache records beyond its
// cap. A revoke is never turned away for a full cache, but before this
// reserve a revoke into a full cache was not recorded either, so the same
// signed revoke could be replayed while the cache stayed full. The reserve
// keeps those revokes recorded while still bounding memory per key at
// perKey+RevokeReserve. Only once the reserve is full too does a revoke
// go through unrecorded, as before.
const RevokeReserve = 64
