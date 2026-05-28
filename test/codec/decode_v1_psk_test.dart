import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_libp2p_pnet/dart_libp2p_pnet.dart';
import 'package:test/test.dart';

void main() {
  final expectedKey = Uint8List.fromList([
    0xb2, 0x1d, 0xe7, 0xdd, 0x7e, 0x0c, 0x5a, 0xaa,
    0x39, 0x4b, 0xd4, 0xfd, 0x8e, 0xad, 0x40, 0xcf,
    0x6a, 0x0e, 0x90, 0x6e, 0x66, 0x03, 0x48, 0xad,
    0x8c, 0x0a, 0x06, 0x04, 0x1e, 0x78, 0xe1, 0xb0,
  ]);

  group('decodeV1Psk', () {
    test('decodes base16 fixture', () {
      final psk = decodeV1PskFromString('''
/key/swarm/psk/1.0.0/
/base16/
b21de7dd7e0c5aaa394bd4fd8ead40cf6a0e906e660348ad8c0a06041e78e1b0
''');
      expect(psk.encoding, PrivateSharedKey.encodingBase16);
      expect(psk.bytes, expectedKey);
    });

    test('decodes base64 fixture', () {
      final psk = decodeV1PskFromString('''
/key/swarm/psk/1.0.0/
/base64/
sh3n3X4MWqo5S9T9jq1Az2oOkG5mA0itjAoGBB544bA=
''');
      expect(psk.encoding, PrivateSharedKey.encodingBase64);
      expect(psk.bytes, expectedKey);
    });

    test('decodes /bin/ with exactly 32 raw bytes', () {
      final body = BytesBuilder(copy: false)
        ..add(utf8.encode('/key/swarm/psk/1.0.0/\n'))
        ..add(utf8.encode('/bin/\n'))
        ..add(expectedKey);
      final psk = decodeV1Psk(body.takeBytes());
      expect(psk.encoding, PrivateSharedKey.encodingBin);
      expect(psk.bytes, expectedKey);
    });

    test('rejects wrong header', () {
      expect(
        () => decodeV1PskFromString('/key/swarm/psk/2.0.0/\n/base16/\n${'ab' * 32}'),
        throwsA(isA<InvalidPskException>()),
      );
    });

    test('rejects unknown encoding', () {
      expect(
        () => decodeV1PskFromString('''
/key/swarm/psk/1.0.0/
/base32/
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
'''),
        throwsA(isA<InvalidPskException>()),
      );
    });

    test('rejects wrong base16 length', () {
      expect(
        () => decodeV1PskFromString('''
/key/swarm/psk/1.0.0/
/base16/
abcd
'''),
        throwsA(isA<InvalidPskException>()),
      );
    });

    test('tolerates CRLF and surrounding whitespace on hex line', () {
      final psk = decodeV1PskFromString(
        '/key/swarm/psk/1.0.0/\r\n'
        '/base16/\r\n'
        '  b21de7dd7e0c5aaa394bd4fd8ead40cf6a0e906e660348ad8c0a06041e78e1b0  \r\n',
      );
      expect(psk.bytes, expectedKey);
    });
  });
}
