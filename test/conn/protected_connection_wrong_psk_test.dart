import 'dart:typed_data';

import 'package:dart_libp2p_pnet/src/conn/memory_pnet_conn.dart';
import 'package:dart_libp2p_pnet/src/conn/protected_connection.dart';
import 'package:test/test.dart';

void main() {
  test('mismatched PSK yields garbage not plaintext', () async {
    final pair = MemoryPnetConnPair.create();
    final psk1 = Uint8List(32);
    final psk2 = Uint8List(32)..[0] = 0xff;

    final c1 = ProtectedConnection(pair.endA, psk1);
    final c2 = ProtectedConnection(pair.endB, psk2);

    final plain = Uint8List.fromList('secret payload'.codeUnits);
    await c1.write(plain);
    final out = await c2.read(plain.length);

    expect(out.length, plain.length);
    expect(out, isNot(equals(plain)));
  });
}
