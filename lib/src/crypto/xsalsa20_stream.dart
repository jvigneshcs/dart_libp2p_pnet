import 'dart:typed_data';

import '../errors/pnet_errors.dart';
import 'hsalsa20.dart';
import 'salsa20_core.dart';

/// Incremental XSalsa20 stream compatible with go-libp2p `davidlazar/go-crypto/salsa20`.
class Xsalsa20Stream {
  Xsalsa20Stream(Uint8List key, Uint8List nonce)
      : _subkey = _expandKey(key, nonce),
        _salsaNonce = _salsaNonceBlock(nonce),
        _counter = 0,
        _blockOffset = 64,
        _keyStream = Uint8List(64);

  static const int keyLength = 32;
  static const int nonceLength = 24;

  final Uint8List _subkey;
  final Uint8List _salsaNonce;
  int _counter;
  int _blockOffset;
  final Uint8List _keyStream;

  /// XOR [data] in place (matching JS `xor.update(chunk, chunk)`).
  Uint8List process(Uint8List data) {
    if (data.isEmpty) return data;
    var i = 0;
    while (i < data.length) {
      if (_blockOffset == 64) {
        _generateBlock();
        _blockOffset = 0;
      }
      data[i] ^= _keyStream[_blockOffset];
      _blockOffset++;
      i++;
    }
    return data;
  }

  /// XOR [input] and return a new buffer.
  Uint8List processCopy(Uint8List input) {
    return process(Uint8List.fromList(input));
  }

  void _generateBlock() {
    final nonce = Uint8List.fromList(_salsaNonce);
    _store64le(nonce, 8, _counter);
    salsaXorKeyStream(
      _keyStream,
      Uint8List(64),
      _subkey,
      nonce,
    );
    _counter += 1;
  }

  static Uint8List _expandKey(Uint8List key, Uint8List nonce) {
    if (key.length != keyLength) {
      throw InvalidCipherParameterException(
        'XSalsa20 key must be $keyLength bytes, got ${key.length}',
      );
    }
    if (nonce.length != nonceLength) {
      throw InvalidCipherParameterException(
        'XSalsa20 nonce must be $nonceLength bytes, got ${nonce.length}',
      );
    }
    final subkey = Uint8List(keyLength);
    hsalsa20(subkey, nonce.sublist(0, 16), key, salsaSigma);
    return subkey;
  }

  static Uint8List _salsaNonceBlock(Uint8List nonce24) {
    final n = Uint8List(16);
    n.setRange(0, 8, nonce24.sublist(16, 24));
    return n;
  }
}

/// XOR a message with XSalsa20 (one-shot).
Uint8List xsalsa20Xor(Uint8List key, Uint8List nonce, Uint8List message) {
  final stream = Xsalsa20Stream(key, nonce);
  return stream.processCopy(message);
}

void _store64le(Uint8List b, int offset, int value) {
  for (var i = 0; i < 8; i++) {
    b[offset + i] = (value >> (8 * i)) & 0xff;
  }
}
