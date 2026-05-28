import 'dart:typed_data';

import 'package:dart_libp2p_pnet/src/conn/memory_pnet_conn.dart';
import 'package:dart_libp2p_pnet/src/conn/protected_connection.dart';
import 'package:test/test.dart';

void main() {
  test('writer sends 24-byte nonce once per direction', () async {
    final psk = Uint8List(32);
    final pair = MemoryPnetConnPair.create();

    final pskA = ProtectedConnection(pair.endA, psk);
    final pskB = ProtectedConnection(pair.endB, psk);

    await pskA.write(Uint8List.fromList([1, 2, 3]));
    final wireA = pair.endB.peekIncoming(max: 24);
    expect(wireA.length, 24);

    await pskB.write(Uint8List.fromList([4, 5]));
    final wireB = pair.endA.peekIncoming(max: 24);
    expect(wireB.length, 24);

    expect(wireA, isNot(equals(wireB)));
  });

  test('second write does not send another nonce', () async {
    final psk = Uint8List(32);
    final pair = MemoryPnetConnPair.create();
    final pskA = ProtectedConnection(pair.endA, psk);

    await pskA.write(Uint8List.fromList([1]));
    final afterFirst = pair.endB.peekIncoming().length;

    await pskA.write(Uint8List.fromList([2, 3, 4]));
    final afterSecond = pair.endB.peekIncoming().length;

    expect(afterSecond, greaterThan(afterFirst));
    expect(afterSecond - afterFirst, 3);
  });
}
