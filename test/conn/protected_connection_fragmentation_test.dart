import 'dart:math';
import 'dart:typed_data';

import 'package:dart_libp2p_pnet/src/conn/memory_pnet_conn.dart';
import 'package:dart_libp2p_pnet/src/conn/protected_connection.dart';
import 'package:test/test.dart';

/// Port of go-libp2p `TestPSKFragmentation`.
void main() {
  test('1000-byte write read in 100-byte chunks', () async {
    final testPsk = Uint8List(32);
    final pair = MemoryPnetConnPair.create();
    final psk1 = ProtectedConnection(pair.endA, testPsk);
    final psk2 = ProtectedConnection(pair.endB, testPsk);

    final rng = Random(42);
    final input = Uint8List.fromList(
      List.generate(1000, (_) => rng.nextInt(256)),
    );
    var remaining = Uint8List.fromList(input);

    final writeDone = psk1.write(input);
    final readDone = () async {
      for (var i = 0; i < 10; i++) {
        final out = await psk2.read(100);
        expect(out.length, 100);
        expect(out, remaining.sublist(0, 100));
        remaining = Uint8List.fromList(remaining.sublist(100));
      }
    }();

    await Future.wait([writeDone, readDone]);
    expect(remaining, isEmpty);
  });
}
