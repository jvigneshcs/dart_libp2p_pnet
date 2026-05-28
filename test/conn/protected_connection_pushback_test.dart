import 'dart:typed_data';

import 'package:dart_libp2p_pnet/src/conn/memory_pnet_conn.dart';
import 'package:dart_libp2p_pnet/src/conn/protected_connection.dart';
import 'package:test/test.dart';

void main() {
  test('pushBack returns plaintext before next wire read', () async {
    final pair = MemoryPnetConnPair.create();
    final psk = Uint8List(32);
    final local = ProtectedConnection(pair.endA, psk);
    final remote = ProtectedConnection(pair.endB, psk);

    await remote.write(Uint8List.fromList([1, 2, 3]));
    final first = await local.read(2);
    expect(first, [1, 2]);

    local.pushBack(Uint8List.fromList([3]));
    final second = await local.read(1);
    expect(second, [3]);
  });
}
