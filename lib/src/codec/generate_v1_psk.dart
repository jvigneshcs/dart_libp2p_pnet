import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:convert/convert.dart';

import 'private_shared_key.dart';

/// Generate `swarm.key` bytes in standard Kubo format (`/base16/`).
Uint8List generateV1Psk({Random? random}) {
  final rng = random ?? Random.secure();
  final key = Uint8List(PrivateSharedKey.length);
  for (var i = 0; i < key.length; i++) {
    key[i] = rng.nextInt(256);
  }
  return encodeV1Psk(key, encoding: PrivateSharedKey.encodingBase16);
}

/// Encode a 32-byte key as a V1 PSK file body.
Uint8List encodeV1Psk(
  Uint8List key, {
  String encoding = PrivateSharedKey.encodingBase16,
}) {
  if (key.length != PrivateSharedKey.length) {
    throw ArgumentError.value(
      key.length,
      'key',
      'must be ${PrivateSharedKey.length} bytes',
    );
  }

  final body = StringBuffer()
    ..writeln(PrivateSharedKey.v1Header)
    ..writeln(encoding);

  switch (encoding) {
    case PrivateSharedKey.encodingBase16:
      body.writeln(hex.encode(key));
    case PrivateSharedKey.encodingBase64:
      body.writeln(base64.encode(key));
    case PrivateSharedKey.encodingBin:
      body.write(String.fromCharCodes(key));
      body.writeln();
    default:
      throw ArgumentError.value(encoding, 'encoding', 'unsupported encoding');
  }

  return Uint8List.fromList(utf8.encode(body.toString()));
}
