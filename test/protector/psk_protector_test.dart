import 'dart:typed_data';

import 'package:dart_libp2p_pnet/dart_libp2p_pnet.dart';
import 'package:dart_libp2p_pnet/src/conn/memory_pnet_conn.dart';
import 'package:test/test.dart';

void main() {
  test('protect wraps and is idempotent per raw connection', () async {
    final key = PrivateSharedKey(Uint8List(32), encoding: '/base16/');
    final protector = PskConnectionProtector(key);
    final pair = MemoryPnetConnPair.create();

    final first = await protector.protect(pair.endA);
    final second = await protector.protect(pair.endA);

    expect(identical(first, second), isTrue);
    expect(first, isA<ProtectedConnection>());
  });

  test('protector roundtrip over memory pipe', () async {
    final key = decodeV1PskFromString('''
/key/swarm/psk/1.0.0/
/base16/
b21de7dd7e0c5aaa394bd4fd8ead40cf6a0e906e660348ad8c0a06041e78e1b0
''');
    final protector = PskConnectionProtector(key);
    final pair = MemoryPnetConnPair.create();

    final a = await protector.protect(pair.endA);
    final b = await protector.protect(pair.endB);

    final msg = Uint8List.fromList('pnet protector test'.codeUnits);
    await a.write(msg);
    final read = await b.read(msg.length);
    expect(read, msg);
  });
}
