/// libp2p Private Network (PNET) V1 — Kubo `swarm.key` codec and XSalsa20 primitives.

export 'src/codec/decode_v1_psk.dart';
export 'src/codec/generate_v1_psk.dart';
export 'src/codec/private_shared_key.dart';
export 'src/conn/pnet_byte_conn.dart';
export 'src/conn/protected_connection.dart';
export 'src/crypto/xsalsa20_stream.dart';
export 'src/errors/pnet_errors.dart';
export 'src/protector/psk_protector.dart';

import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;

import 'src/codec/decode_v1_psk.dart';
import 'src/codec/generate_v1_psk.dart';
import 'src/codec/private_shared_key.dart';

/// Load and parse a Kubo `swarm.key` file.
Future<PrivateSharedKey> loadSwarmKeyFile(String path) async {
  final bytes = await File(path).readAsBytes();
  return decodeV1Psk(bytes);
}

/// Write a V1 PSK to a `swarm.key` file (`/base16/` encoding).
Future<void> writeSwarmKeyFile(String path, PrivateSharedKey key) async {
  final file = File(path);
  await file.writeAsBytes(encodeV1Psk(key.bytes, encoding: key.encoding));
}

/// Short fingerprint for logging (SHA-256, first 8 bytes as hex).
String pskFingerprint(PrivateSharedKey key) {
  final digest = crypto.sha256.convert(key.bytes);
  return digest.bytes
      .sublist(0, 8)
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();
}
