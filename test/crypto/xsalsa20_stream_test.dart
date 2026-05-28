import 'dart:math';
import 'dart:typed_data';

import 'package:dart_libp2p_pnet/dart_libp2p_pnet.dart';
import 'package:test/test.dart';

void main() {
  final zeroKey = Uint8List(32);
  final zeroNonce = Uint8List(24);

  group('Xsalsa20Stream', () {
    test('matches go-libp2p davidlazar/salsa20 for hello world', () {
      const goVector = 'd20b4ab3240ed5a016beb7';
      final msg = Uint8List.fromList('hello world'.codeUnits);
      final out = xsalsa20Xor(zeroKey, zeroNonce, msg);
      expect(_hex(out), goVector);
    });

    test('incremental process matches one-shot', () {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final nonce = Uint8List.fromList(List.generate(24, (i) => 255 - i));
      final rng = Random(42);
      final input = Uint8List.fromList(
        List.generate(1000, (_) => rng.nextInt(256)),
      );

      final oneShot = xsalsa20Xor(key, nonce, Uint8List.fromList(input));

      final stream = Xsalsa20Stream(key, nonce);
      final incremental = Uint8List.fromList(input);
      for (var offset = 0; offset < incremental.length; offset += 100) {
        final end = min(offset + 100, incremental.length);
        // Uint8List.sublist views do not propagate in-place writes; copy chunk.
        final chunk = Uint8List.fromList(incremental.sublist(offset, end));
        stream.process(chunk);
        incremental.setRange(offset, end, chunk);
      }

      expect(incremental, oneShot);
    });

    test('double XOR restores plaintext', () {
      final key = Uint8List.fromList(List.generate(32, (i) => i * 7));
      final nonce = Uint8List.fromList(List.generate(24, (i) => i * 3));
      final plain = Uint8List.fromList('private swarm test payload'.codeUnits);

      final enc = Xsalsa20Stream(key, nonce).processCopy(plain);
      final dec = Xsalsa20Stream(key, nonce).processCopy(enc);
      expect(dec, plain);
    });

    test('different nonces produce different ciphertext', () {
      final key = Uint8List(32);
      final n1 = Uint8List(24);
      final n2 = Uint8List(24)..[23] = 1;
      final msg = Uint8List.fromList([1, 2, 3, 4, 5]);

      final c1 = xsalsa20Xor(key, n1, msg);
      final c2 = xsalsa20Xor(key, n2, msg);
      expect(c1, isNot(equals(c2)));
    });

    test('rejects invalid key/nonce sizes', () {
      expect(
        () => Xsalsa20Stream(Uint8List(16), zeroNonce),
        throwsA(isA<InvalidCipherParameterException>()),
      );
      expect(
        () => Xsalsa20Stream(zeroKey, Uint8List(8)),
        throwsA(isA<InvalidCipherParameterException>()),
      );
    });
  });
}

String _hex(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
