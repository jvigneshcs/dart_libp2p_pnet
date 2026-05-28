import 'dart:collection';
import 'dart:math';
import 'dart:typed_data';

import '../codec/private_shared_key.dart';
import '../crypto/xsalsa20_stream.dart';
import '../errors/pnet_errors.dart';
import 'pnet_byte_conn.dart';

/// PNET-protected connection matching go-libp2p `psk_conn.go`.
class ProtectedConnection implements PnetByteConn {
  ProtectedConnection(this._raw, Uint8List psk)
      : _psk = Uint8List.fromList(psk) {
    if (_psk.length != PrivateSharedKey.length) {
      throw InvalidPskLengthException(_psk.length);
    }
  }

  /// Wrap [raw] with a [PrivateSharedKey].
  factory ProtectedConnection.fromKey(PnetByteConn raw, PrivateSharedKey key) {
    return ProtectedConnection(raw, key.bytes);
  }

  static const int nonceLength = Xsalsa20Stream.nonceLength;

  final PnetByteConn _raw;
  final Uint8List _psk;

  Xsalsa20Stream? _readCipher;
  Xsalsa20Stream? _writeCipher;
  bool _readNonceDone = false;
  bool _writeNonceDone = false;

  final Queue<Uint8List> _pushBack = Queue<Uint8List>();

  /// Underlying (unprotected) connection for tests.
  PnetByteConn get raw => _raw;

  @override
  bool get isClosed => _raw.isClosed;

  @override
  void pushBack(Uint8List data) {
    if (data.isEmpty) return;
    if (!_readNonceDone) {
      throw StateError('cannot pushBack before PNET read nonce is consumed');
    }
    _pushBack.add(Uint8List.fromList(data));
  }

  @override
  Future<Uint8List> read([int? length]) async {
    await _ensureReadNonce();

    final out = BytesBuilder(copy: false);
    while (length == null || out.length < length) {
      if (_pushBack.isNotEmpty) {
        out.add(_takePushBack(length == null ? null : length - out.length));
        if (length == null) break;
        continue;
      }

      final chunk = await _raw.read(
        length == null ? null : length - out.length,
      );
      if (chunk.isEmpty) break;

      final decrypted = Uint8List.fromList(chunk);
      _readCipher!.process(decrypted);
      out.add(decrypted);

      if (length == null) break;
    }

    return Uint8List.fromList(out.takeBytes());
  }

  @override
  Future<void> write(Uint8List data) async {
    if (data.isEmpty) return;
    await _ensureWriteNonce();

    final encrypted = _writeCipher!.processCopy(data);
    await _raw.write(encrypted);
  }

  @override
  Future<void> close() => _raw.close();

  Future<void> _ensureReadNonce() async {
    if (_readNonceDone) return;
    final nonce = await _readFullRaw(nonceLength);
    if (nonce.length != nonceLength) {
      throw PnetShortNonceException(nonce.length);
    }
    _readCipher = Xsalsa20Stream(_psk, nonce);
    _readNonceDone = true;
  }

  Future<void> _ensureWriteNonce() async {
    if (_writeNonceDone) return;
    final nonce = Uint8List(nonceLength);
    for (var i = 0; i < nonceLength; i++) {
      nonce[i] = Random.secure().nextInt(256);
    }
    await _raw.write(nonce);
    _writeCipher = Xsalsa20Stream(_psk, nonce);
    _writeNonceDone = true;
  }

  Future<Uint8List> _readFullRaw(int n) async {
    final buf = BytesBuilder(copy: false);
    while (buf.length < n) {
      final chunk = await _raw.read(n - buf.length);
      if (chunk.isEmpty) {
        throw PnetShortNonceException(buf.length);
      }
      buf.add(chunk);
    }
    return Uint8List.fromList(buf.takeBytes());
  }

  Uint8List _takePushBack(int? max) {
    if (_pushBack.isEmpty) return Uint8List(0);
    if (max == null) {
      final out = BytesBuilder(copy: false);
      while (_pushBack.isNotEmpty) {
        out.add(_pushBack.removeFirst());
      }
      return Uint8List.fromList(out.takeBytes());
    }
    final out = BytesBuilder(copy: false);
    while (out.length < max && _pushBack.isNotEmpty) {
      final chunk = _pushBack.first;
      final need = max - out.length;
      if (chunk.length <= need) {
        _pushBack.removeFirst();
        out.add(chunk);
      } else {
        out.add(chunk.sublist(0, need));
        _pushBack.removeFirst();
        _pushBack.addFirst(chunk.sublist(need));
      }
    }
    return Uint8List.fromList(out.takeBytes());
  }
}
