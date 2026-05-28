import 'dart:typed_data';

import 'package:dart_libp2p_pnet/src/conn/memory_pnet_conn.dart';
import 'package:dart_libp2p_pnet/src/conn/protected_connection.dart';
import 'package:test/test.dart';

/// Port of go-libp2p `TestPSKSimpelMessges`.
void main() {
  late Uint8List testPsk;

  setUp(() {
    testPsk = Uint8List(32);
  });

  test('same PSK roundtrips hello world (net.Pipe)', () async {
    final pair = MemoryPnetConnPair.create();
    final psk1 = ProtectedConnection(pair.endA, testPsk);
    final psk2 = ProtectedConnection(pair.endB, testPsk);

    final msg1 = Uint8List.fromList('hello world'.codeUnits);

    final writeDone = psk1.write(msg1);
    final readFuture = psk2.read(msg1.length);
    await writeDone;
    final read = await readFuture;

    expect(read.length, msg1.length);
    expect(read, msg1);
  });
}
