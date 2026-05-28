# dart_libp2p_pnet

libp2p **Private Network (PNET) V1** primitives for Dart — Kubo-compatible `swarm.key` codec and XSalsa20 stream encryption matching [go-libp2p](https://github.com/libp2p/go-libp2p) `davidlazar/go-crypto/salsa20`.

## Features

- `decodeV1Psk` / `generateV1Psk` — `/key/swarm/psk/1.0.0/` with `/base16/`, `/base64/`, `/bin/`
- `Xsalsa20Stream` — incremental XOR compatible with go-libp2p PNET connections
- `ProtectedConnection` / `PskConnectionProtector` — PNET byte-stream wrapper (go `psk_conn.go`)
- `PnetByteConn` — minimal read/write/pushBack interface for Phase 3 `TransportConn` adapters
- `loadSwarmKeyFile` / `writeSwarmKeyFile` / `pskFingerprint`

## Usage

```dart
import 'package:dart_libp2p_pnet/dart_libp2p_pnet.dart';

final key = await loadSwarmKeyFile('/path/to/swarm.key');
print('fingerprint: ${pskFingerprint(key)}');

final protector = PskConnectionProtector(key);
// Phase 3: await protector.protect(transportConnAdapter);
```

## Tests

```bash
dart analyze && dart test
```

Go cross-check vector (zero key/nonce, `"hello world"`): `d20b4ab3240ed5a016beb7`

## Phase status

- **Phase 1**: codec + XSalsa20 — complete
- **Phase 2**: protected connection wrapper + `PskConnectionProtector` — complete
- **Phase 3**: `dart_libp2p` Swarm integration
