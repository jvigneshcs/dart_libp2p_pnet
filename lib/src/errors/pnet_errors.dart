/// Errors for PNET (private swarm key) operations.
sealed class PnetException implements Exception {
  const PnetException(this.message);

  final String message;

  @override
  String toString() => 'PnetException: $message';
}

/// Invalid or malformed `swarm.key` / V1 PSK input.
final class InvalidPskException extends PnetException {
  const InvalidPskException(super.message);
}

/// PSK length is not 32 bytes after decoding.
final class InvalidPskLengthException extends PnetException {
  const InvalidPskLengthException(int length)
      : super('PSK must be exactly 32 bytes, got $length');
}

/// XSalsa20 nonce/key size violation.
final class InvalidCipherParameterException extends PnetException {
  const InvalidCipherParameterException(super.message);
}

/// Failed to read the 24-byte PNET nonce from the wire.
final class PnetShortNonceException extends PnetException {
  PnetShortNonceException(int got)
      : super('could not read full nonce (expected 24 bytes, got $got)');
}
