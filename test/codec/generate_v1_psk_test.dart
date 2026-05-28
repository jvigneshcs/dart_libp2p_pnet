import 'package:dart_libp2p_pnet/dart_libp2p_pnet.dart';
import 'package:test/test.dart';

void main() {
  group('generateV1Psk', () {
    test('produces valid decodable base16 format', () {
      final encoded = generateV1Psk();
      final text = String.fromCharCodes(encoded);
      expect(text, startsWith('/key/swarm/psk/1.0.0/'));
      expect(text, contains('/base16/'));

      final psk = decodeV1Psk(encoded);
      expect(psk.bytes.length, PrivateSharedKey.length);
      expect(psk.encoding, PrivateSharedKey.encodingBase16);
    });

    test('roundtrip encode/decode preserves key', () {
      final original = decodeV1PskFromString('''
/key/swarm/psk/1.0.0/
/base16/
b21de7dd7e0c5aaa394bd4fd8ead40cf6a0e906e660348ad8c0a06041e78e1b0
''');
      final encoded = encodeV1Psk(original.bytes);
      final roundtrip = decodeV1Psk(encoded);
      expect(roundtrip.bytes, original.bytes);
    });

    test('pskFingerprint is stable hex prefix', () {
      final psk = decodeV1PskFromString('''
/key/swarm/psk/1.0.0/
/base16/
b21de7dd7e0c5aaa394bd4fd8ead40cf6a0e906e660348ad8c0a06041e78e1b0
''');
      final fp = pskFingerprint(psk);
      expect(fp.length, 16);
      expect(fp, matches(RegExp(r'^[0-9a-f]{16}$')));
    });
  });
}
