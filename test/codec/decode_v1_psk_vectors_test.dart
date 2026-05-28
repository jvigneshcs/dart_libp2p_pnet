import 'dart:io';

import 'package:dart_libp2p_pnet/dart_libp2p_pnet.dart';
import 'package:test/test.dart';

void main() {
  final expectedHex =
      'b21de7dd7e0c5aaa394bd4fd8ead40cf6a0e906e660348ad8c0a06041e78e1b0';

  group('fixture files', () {
    test('swarm_base16.key', () async {
      final path =
          'test/fixtures/swarm_base16.key';
      final bytes = await File(path).readAsBytes();
      final psk = decodeV1Psk(bytes);
      expect(psk.encoding, PrivateSharedKey.encodingBase16);
      expect(
        psk.bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
        expectedHex,
      );
    });

    test('swarm_base64.key', () async {
      final bytes = await File('test/fixtures/swarm_base64.key').readAsBytes();
      final psk = decodeV1Psk(bytes);
      expect(psk.encoding, PrivateSharedKey.encodingBase64);
      expect(
        psk.bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
        expectedHex,
      );
    });

    test('loadSwarmKeyFile', () async {
      final psk = await loadSwarmKeyFile('test/fixtures/swarm_base16.key');
      expect(psk.bytes.length, 32);
    });
  });
}
