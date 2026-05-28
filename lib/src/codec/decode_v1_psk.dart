import 'dart:convert';
import 'dart:typed_data';

import 'package:convert/convert.dart';

import '../errors/pnet_errors.dart';
import 'private_shared_key.dart';

/// Parse Kubo/libp2p V1 PSK bytes (`swarm.key` format).
PrivateSharedKey decodeV1Psk(Uint8List input) {
  final parsed = _parseHeaders(input);
  final lines = parsed.lines;

  if (lines.isEmpty) {
    throw const InvalidPskException('empty PSK input');
  }
  if (lines[0] != PrivateSharedKey.v1Header) {
    throw InvalidPskException(
      'expected header ${PrivateSharedKey.v1Header}, got: ${lines[0]}',
    );
  }
  if (lines.length < 2) {
    throw const InvalidPskException('missing encoding line');
  }

  final encoding = lines[1];
  final Uint8List bytes;
  switch (encoding) {
    case PrivateSharedKey.encodingBase16:
      if (lines.length < 3) {
        throw const InvalidPskException('missing base16 key line');
      }
      bytes = _decodeBase16(lines[2]);
    case PrivateSharedKey.encodingBase64:
      if (lines.length < 3) {
        throw const InvalidPskException('missing base64 key line');
      }
      bytes = _decodeBase64(lines[2]);
    case PrivateSharedKey.encodingBin:
      bytes = _decodeBinBytes(input, parsed.payloadOffset);
    default:
      throw InvalidPskException('unknown encoding: $encoding');
  }

  if (bytes.length != PrivateSharedKey.length) {
    throw InvalidPskLengthException(bytes.length);
  }

  return PrivateSharedKey(bytes, encoding: encoding);
}

/// Parse V1 PSK from a UTF-8 string (supports `\n`, `\r\n`, trailing whitespace).
PrivateSharedKey decodeV1PskFromString(String text) {
  return decodeV1Psk(Uint8List.fromList(utf8.encode(text)));
}

class _ParsedHeaders {
  _ParsedHeaders({required this.lines, required this.payloadOffset});

  final List<String> lines;
  final int payloadOffset;
}

_ParsedHeaders _parseHeaders(Uint8List input) {
  final lines = <String>[];
  var i = 0;
  var lineStart = 0;
  var payloadOffset = 0;

  for (var lineNum = 0; lineNum < 2; lineNum++) {
    while (i < input.length && input[i] != 0x0a) {
      i++;
    }
    var end = i;
    if (end > lineStart && input[end - 1] == 0x0d) end--;
    if (end <= lineStart) {
      throw const InvalidPskException('unexpected empty header line');
    }
    lines.add(
      utf8.decode(input.sublist(lineStart, end), allowMalformed: false).trim(),
    );
    if (i < input.length) i++;
    lineStart = i;
    payloadOffset = i;
  }

  if (lines.length >= 2 &&
      lines[1] != PrivateSharedKey.encodingBin &&
      payloadOffset < input.length) {
    var end = input.length;
    while (end > payloadOffset &&
        (input[end - 1] == 0x0a || input[end - 1] == 0x0d)) {
      end--;
    }
    if (end > payloadOffset) {
      final third = utf8
          .decode(input.sublist(payloadOffset, end), allowMalformed: false)
          .trim();
      if (third.isNotEmpty) lines.add(third);
    }
  }

  return _ParsedHeaders(lines: lines, payloadOffset: payloadOffset);
}

Uint8List _decodeBase16(String line) {
  final cleaned = line.replaceAll(RegExp(r'\s'), '');
  if (cleaned.length != 64) {
    throw InvalidPskException(
      'base16 key must be 64 hex characters, got ${cleaned.length}',
    );
  }
  try {
    return Uint8List.fromList(hex.decode(cleaned));
  } on FormatException catch (e) {
    throw InvalidPskException('invalid base16: $e');
  }
}

Uint8List _decodeBase64(String line) {
  final cleaned = line.replaceAll(RegExp(r'\s'), '');
  try {
    return Uint8List.fromList(base64.decode(cleaned));
  } on FormatException catch (e) {
    throw InvalidPskException('invalid base64: $e');
  }
}

/// Read exactly 32 raw bytes after the encoding header line (go-libp2p `ReadFull`).
Uint8List _decodeBinBytes(Uint8List input, int offset) {
  if (offset + PrivateSharedKey.length > input.length) {
    throw const InvalidPskException('insufficient binary key bytes');
  }
  return Uint8List.fromList(
    input.sublist(offset, offset + PrivateSharedKey.length),
  );
}
