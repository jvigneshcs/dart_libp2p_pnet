import 'dart:typed_data';

import '../codec/private_shared_key.dart';
import '../conn/pnet_byte_conn.dart';
import '../conn/protected_connection.dart';

/// Wraps raw transport connections with PNET (go-libp2p `NewProtectedConn`).
class PskConnectionProtector {
  PskConnectionProtector(PrivateSharedKey key) : _key = key;

  PskConnectionProtector.bytes(Uint8List psk32)
      : _key = PrivateSharedKey(psk32, encoding: PrivateSharedKey.encodingBase16);

  final PrivateSharedKey _key;
  final Map<PnetByteConn, ProtectedConnection> _byRaw = {};

  /// Wrap [raw] with XSalsa20 PNET. Idempotent per [raw] instance.
  Future<PnetByteConn> protect(PnetByteConn raw) async {
    if (raw is ProtectedConnection) return raw;
    return _byRaw.putIfAbsent(
      raw,
      () => ProtectedConnection.fromKey(raw, _key),
    );
  }

  PrivateSharedKey get key => _key;
}
