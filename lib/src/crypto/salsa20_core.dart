import 'dart:typed_data';

/// Salsa20 sigma constant (`expand 32-byte k`).
final Uint8List salsaSigma = Uint8List.fromList('expand 32-byte k'.codeUnits);

const _tau = 'expand 16-byte k';

/// XOR [input] into [out] using Salsa20 with 32-byte [key] and 16-byte [nonce].
/// [nonce] bytes 8–15 are the block counter (little-endian uint64), per go-libp2p.
void salsaXorKeyStream(
  Uint8List out,
  Uint8List input,
  Uint8List key32,
  Uint8List nonce16,
) {
  final state = List<int>.filled(16, 0);
  _setKey(state, key32, nonce16.sublist(0, 8));

  // Counter from nonce bytes 8–15 (golang salsa20 blocks).
  state[8] = _load32le(nonce16, 8);
  state[9] = _load32le(nonce16, 12);

  final block = List<int>.filled(16, 0);
  final keyStream = Uint8List(64);
  var offset = 0;

  while (offset < input.length) {
    _salsa20Core(20, state, block);
    for (var i = 0; i < 16; i++) {
      _store32le(keyStream, i * 4, block[i]);
    }

    final chunk = input.length - offset < 64 ? input.length - offset : 64;
    for (var i = 0; i < chunk; i++) {
      out[offset + i] = input[offset + i] ^ keyStream[i];
    }

    offset += chunk;
    state[8] = (state[8] + 1) & 0xffffffff;
    if (state[8] == 0) {
      state[9] = (state[9] + 1) & 0xffffffff;
    }
  }
}

void _setKey(List<int> state, Uint8List key, Uint8List iv8) {
  state[1] = _load32le(key, 0);
  state[2] = _load32le(key, 4);
  state[3] = _load32le(key, 8);
  state[4] = _load32le(key, 12);

  final constants = key.length == 32 ? salsaSigma : Uint8List.fromList(_tau.codeUnits);
  final koff = key.length == 32 ? 16 : 0;

  state[11] = _load32le(key, koff);
  state[12] = _load32le(key, koff + 4);
  state[13] = _load32le(key, koff + 8);
  state[14] = _load32le(key, koff + 12);
  state[0] = _load32le(constants, 0);
  state[5] = _load32le(constants, 4);
  state[10] = _load32le(constants, 8);
  state[15] = _load32le(constants, 12);

  state[6] = _load32le(iv8, 0);
  state[7] = _load32le(iv8, 4);
  state[8] = 0;
  state[9] = 0;
}

/// Pointycastle/BouncyCastle Salsa20 core (20 rounds).
void _salsa20Core(int rounds, List<int> input, List<int> x) {
  x.setAll(0, input);

  for (var i = rounds; i > 0; i -= 2) {
    x[4] = _xorRotl(x[4], x[0] + x[12], 7);
    x[8] = _xorRotl(x[8], x[4] + x[0], 9);
    x[12] = _xorRotl(x[12], x[8] + x[4], 13);
    x[0] = _xorRotl(x[0], x[12] + x[8], 18);
    x[9] = _xorRotl(x[9], x[5] + x[1], 7);
    x[13] = _xorRotl(x[13], x[9] + x[5], 9);
    x[1] = _xorRotl(x[1], x[13] + x[9], 13);
    x[5] = _xorRotl(x[5], x[1] + x[13], 18);
    x[14] = _xorRotl(x[14], x[10] + x[6], 7);
    x[2] = _xorRotl(x[2], x[14] + x[10], 9);
    x[6] = _xorRotl(x[6], x[2] + x[14], 13);
    x[10] = _xorRotl(x[10], x[6] + x[2], 18);
    x[3] = _xorRotl(x[3], x[15] + x[11], 7);
    x[7] = _xorRotl(x[7], x[3] + x[15], 9);
    x[11] = _xorRotl(x[11], x[7] + x[3], 13);
    x[15] = _xorRotl(x[15], x[11] + x[7], 18);
    x[1] = _xorRotl(x[1], x[0] + x[3], 7);
    x[2] = _xorRotl(x[2], x[1] + x[0], 9);
    x[3] = _xorRotl(x[3], x[2] + x[1], 13);
    x[0] = _xorRotl(x[0], x[3] + x[2], 18);
    x[6] = _xorRotl(x[6], x[5] + x[4], 7);
    x[7] = _xorRotl(x[7], x[6] + x[5], 9);
    x[4] = _xorRotl(x[4], x[7] + x[6], 13);
    x[5] = _xorRotl(x[5], x[4] + x[7], 18);
    x[11] = _xorRotl(x[11], x[10] + x[9], 7);
    x[8] = _xorRotl(x[8], x[11] + x[10], 9);
    x[9] = _xorRotl(x[9], x[8] + x[11], 13);
    x[10] = _xorRotl(x[10], x[9] + x[8], 18);
    x[12] = _xorRotl(x[12], x[15] + x[14], 7);
    x[13] = _xorRotl(x[13], x[12] + x[15], 9);
    x[14] = _xorRotl(x[14], x[13] + x[12], 13);
    x[15] = _xorRotl(x[15], x[14] + x[13], 18);
  }

  for (var i = 0; i < 16; i++) {
    x[i] = (x[i] + input[i]) & 0xffffffff;
  }
}

int _xorRotl(int x, int y, int shift) =>
    x ^ _rotl32(y & 0xffffffff, shift);

int _load32le(Uint8List b, int offset) {
  return b[offset] |
      (b[offset + 1] << 8) |
      (b[offset + 2] << 16) |
      (b[offset + 3] << 24);
}

void _store32le(Uint8List b, int offset, int value) {
  b[offset] = value & 0xff;
  b[offset + 1] = (value >> 8) & 0xff;
  b[offset + 2] = (value >> 16) & 0xff;
  b[offset + 3] = (value >> 24) & 0xff;
}

int _rotl32(int v, int c) => ((v << c) | (v >> (32 - c))) & 0xffffffff;
