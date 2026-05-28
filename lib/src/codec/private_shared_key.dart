import 'dart:typed_data';

/// Decoded libp2p PNET V1 pre-shared key (32 bytes).
class PrivateSharedKey {
  const PrivateSharedKey(this.bytes, {required this.encoding});

  /// Exactly 32 bytes.
  final Uint8List bytes;

  /// Encoding marker from the file, e.g. `/base16/`.
  final String encoding;

  static const int length = 32;

  static const String v1Header = '/key/swarm/psk/1.0.0/';
  static const String encodingBase16 = '/base16/';
  static const String encodingBase64 = '/base64/';
  static const String encodingBin = '/bin/';
}
